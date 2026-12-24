local idx = 1
local function nextArg()
  local v = ARGV[idx]
  idx = idx + 1
  return v
end

local function roundInt(x)
  if x >= 0 then
    return math.floor(x + 0.5)
  end
  return math.ceil(x - 0.5)
end

local function round2(x)
  return roundInt(x * 100) / 100
end

local function checkPreConditions(n)
  for j = 1, n do
    local op = nextArg()
    local field = nextArg()
    local expected = nextArg()
    if op == 'hexists_zero' then
      if redis.call('HEXISTS', KEYS[j], field) == 1 then
        return false
      end
    elseif op == 'get_eq' then
      if redis.call('GET', KEYS[j]) ~= expected then
        return false
      end
    elseif op == 'get_prefix' then
      local val = redis.call('GET', KEYS[j])
      if not val or string.sub(val, 1, #expected) ~= expected or #val <= #expected then
        return false
      end
    else
      return nil
    end
  end
  return true
end

local function nextRiskKeys(stored, dedupKey, nowSec, maxKeys, winSec)
  if dedupKey == '' then
    return '', false
  end
  local startStr, list = string.match(stored or '', '^(%d+):(.*)$')
  local start = tonumber(startStr)
  if not start or start > nowSec or (winSec > 0 and nowSec - start >= winSec) then
    start, list = nowSec, ''
  end
  local kept = {}
  for item in string.gmatch(list, '[^,]+') do
    local k = string.match(item, '^%s*(.-)%s*$')
    if k ~= '' then
      if k == dedupKey then
        return stored, true
      end
      table.insert(kept, k)
    end
  end
  table.insert(kept, dedupKey)
  while #kept > maxKeys do
    table.remove(kept, 1)
  end
  return string.format('%d', start) .. ':' .. table.concat(kept, ','), false
end

local function chargeQuota(q24, q10, qs, nowSec, cfg, q24CSV, q10CSV, recSlow, slowMem)
  if q24CSV ~= '' then
    local card = redis.call('SCARD', q24)
    for item in string.gmatch(q24CSV, '[^,]+') do
      if card < cfg.maxQuotaMem then
        card = card + redis.call('SADD', q24, item)
      end
    end
    redis.call('EXPIRE', q24, cfg.q24TTL)
  end
  if q10CSV ~= '' then
    local hlen = redis.call('HLEN', q10)
    for item in string.gmatch(q10CSV, '[^,]+') do
      if hlen < cfg.maxQuotaMem then
        hlen = hlen + redis.call('HSETNX', q10, item, '1')
      end
    end
    redis.call('EXPIRE', q10, cfg.q10TTL)
  end
  if recSlow == 1 then
    redis.call('ZREMRANGEBYSCORE', qs, '-inf', nowSec - cfg.qsTTL)
    redis.call('ZADD', qs, nowSec, slowMem)
    redis.call('ZREMRANGEBYRANK', qs, 0, -cfg.maxQuotaMem - 1)
    redis.call('EXPIRE', qs, cfg.qsTTL)
  end
end

local function checkQuotaTypes(q24, q10, qs)
  local checks = { { q24, 'set' }, { q10, 'hash' }, { qs, 'zset' } }
  for j = 1, 3 do
    local actual = redis.call('TYPE', checks[j][1]).ok
    if actual ~= 'none' and actual ~= checks[j][2] then
      return false
    end
  end
  return true
end

local function advanceHold(holdKey, netHundredths, nowSec, cfg)
  local state = redis.call('HMGET', holdKey, 'level', 'since', 'below', 'last')
  local had = state[1] ~= false
  local level = tonumber(state[1] or 0)
  local since = tonumber(state[2] or 0)
  local below = tonumber(state[3] or 0)
  local last = tonumber(state[4] or 0)
  if not level or not since or not below or not last or last > nowSec or level < 0 or level > 3 or level % 1 ~= 0 then
    return nil
  end
  if level > 0 and (since <= 0 or since > last or below < 0 or below > last) then
    return nil
  end
  local wanted = 0
  for j = 1, 3 do
    if netHundredths >= cfg.entry[j] then
      wanted = j
    end
  end
  if wanted > level then
    level, since, below = wanted, nowSec, 0
  elseif level > 0 and netHundredths < cfg.exit[level] then
    if below == 0 then
      below = nowSec
    end
    if nowSec - below >= cfg.holdCooldown then
      level, since, below = level - 1, nowSec, 0
    end
  else
    below = 0
  end
  if level == 0 then
    since, below = 0, 0
  end
  return { level = level, since = since, below = below, had = had }
end

local function computeRisk(pKey, inp, nowSec, cfg)
  local prof = redis.call('HMGET', pKey, 'risk', 'risk_ts', 'risk_fz', 'risk_hits', 'risk_keys')
  local prevR = tonumber(prof[1]) or 0
  local prevTS = tonumber(prof[2]) or 0
  local prevFZ = tonumber(prof[3]) or 0
  local prevHits = tonumber(prof[4]) or 0
  local prevKeys = prof[5] or ''
  if prevR < 0 then prevR = 0 end
  if prevR > cfg.maxRisk then prevR = cfg.maxRisk end

  local startTS = prevTS
  if prevFZ > startTS then startTS = prevFZ end
  local decayed = prevR
  if prevR > 0 and startTS > 0 and nowSec > startTS then
    local hl = cfg.hlLow
    if prevR >= cfg.rHighSplit then hl = cfg.hlHigh end
    if hl > 0 then
      decayed = prevR * (2 ^ (-(nowSec - startTS) / hl))
    end
  end

  local newR, newFZ = decayed, prevFZ
  local acc, dedup = 0, 0
  local writeKeys, finalKeys = nil, prevKeys
  if inp.hardBlock == 1 then
    newR = cfg.maxRisk
    acc = 1
    if cfg.freezeWin > 0 then
      local cand = nowSec + cfg.freezeWin
      if cand > newFZ then newFZ = cand end
    end
  elseif inp.accumulate == 1 and inp.riskScore > 0 then
    local candKeys, isRep = nextRiskKeys(prevKeys, inp.dedupKey, nowSec, cfg.maxRiskKeys, cfg.keyWin)
    if isRep then
      dedup = 1
    else
      local alpha = cfg.alphaHigh
      if inp.trust < cfg.alphaSplit then alpha = cfg.alphaLow end
      local residual = inp.riskScore
      if cfg.useNetRes == 1 then
        residual = math.max(0, inp.riskScore - inp.deduction)
      end
      if residual >= cfg.netResMin then
        newR = math.min(cfg.maxRisk, decayed + alpha * residual)
        acc = 1
        if inp.riskScore >= cfg.freezeMinE and cfg.freezeWin > 0 then
          local cand = nowSec + cfg.freezeWin
          if cand > newFZ then newFZ = cand end
        end
        if inp.dedupKey ~= '' then
          writeKeys = candKeys
          finalKeys = candKeys
        end
      end
    end
  end

  local decayedR = round2(decayed)
  local newRRounded = round2(newR)
  local netRisk = round2(newRRounded - inp.deduction)
  local finalHits, finalTS = prevHits, prevTS
  if acc == 1 then
    finalHits = prevHits + 1
    finalTS = nowSec
  end
  return {
    decayedR = decayedR,
    newR = newRRounded,
    netRisk = netRisk,
    netHundredths = roundInt(netRisk * 100),
    newFZ = math.floor(newFZ),
    acc = acc,
    dedup = dedup,
    writeKeys = writeKeys,
    finalKeys = finalKeys,
    finalHits = finalHits,
    finalTS = finalTS,
  }
end

local numPre = tonumber(nextArg())
local preOK = checkPreConditions(numPre)
if preOK == nil then
  return redis.error_reply('ERR unknown precheck op')
end
if not preOK then
  return { 'PRECHECK_FAILED' }
end

local nowSec = tonumber(nextArg())
local useHold = tonumber(nextArg())
local cfg = {
  hlLow = tonumber(nextArg()),
  hlHigh = tonumber(nextArg()),
  rHighSplit = tonumber(nextArg()),
  freezeWin = tonumber(nextArg()),
  freezeMinE = tonumber(nextArg()),
  maxRisk = tonumber(nextArg()),
  alphaLow = tonumber(nextArg()),
  alphaHigh = tonumber(nextArg()),
  alphaSplit = tonumber(nextArg()),
  useNetRes = tonumber(nextArg()),
  netResMin = tonumber(nextArg()),
  keyWin = tonumber(nextArg()),
  maxRiskKeys = tonumber(nextArg()),
  profileTTL = tonumber(nextArg()),
  q24TTL = tonumber(nextArg()),
  q10TTL = tonumber(nextArg()),
  qsTTL = tonumber(nextArg()),
  maxQuotaMem = tonumber(nextArg()),
  entry = { tonumber(nextArg()), tonumber(nextArg()), tonumber(nextArg()) },
  exit = { tonumber(nextArg()), tonumber(nextArg()), tonumber(nextArg()) },
  holdCooldown = tonumber(nextArg()),
}

local numTargets = tonumber(nextArg())
local plan = {}
for t = 0, numTargets - 1 do
  local base = numPre + t * 5
  local pKey = KEYS[base + 1]
  local q24Key = KEYS[base + 2]
  local q10Key = KEYS[base + 3]
  local qsKey = KEYS[base + 4]
  local holdKey = KEYS[base + 5]
  local inp = {
    trust = tonumber(nextArg()),
    deduction = tonumber(nextArg()),
    riskScore = tonumber(nextArg()),
    hardBlock = tonumber(nextArg()),
    accumulate = tonumber(nextArg()),
    dedupKey = nextArg(),
    hasQuota = tonumber(nextArg()),
    q24CSV = nextArg(),
    q10CSV = nextArg(),
    recSlow = tonumber(nextArg()),
    slowMem = nextArg(),
  }
  if inp.hasQuota == 1 and not checkQuotaTypes(q24Key, q10Key, qsKey) then
    return redis.error_reply('WRONGTYPE entity quota ledger')
  end
  local rk = computeRisk(pKey, inp, nowSec, cfg)
  local hd = { level = 0, since = 0, below = 0, had = false }
  if useHold == 1 then
    hd = advanceHold(holdKey, rk.netHundredths, nowSec, cfg)
    if not hd then
      return { 'HOLD_INVALID' }
    end
  end
  table.insert(plan, { pKey = pKey, q24Key = q24Key, q10Key = q10Key, qsKey = qsKey, holdKey = holdKey, inp = inp, rk = rk, hd = hd })
end

local out = { 'OK' }
for _, item in ipairs(plan) do
  local rk, hd, inp = item.rk, item.hd, item.inp
  if rk.acc == 1 then
    redis.call('HSET', item.pKey,
      'v', '1',
      'risk', string.format('%.2f', rk.newR),
      'risk_ts', tostring(nowSec),
      'risk_fz', tostring(rk.newFZ),
      'updated_at', tostring(nowSec)
    )
    if rk.writeKeys then
      redis.call('HSET', item.pKey, 'risk_keys', rk.writeKeys)
    end
    redis.call('HINCRBY', item.pKey, 'risk_hits', 1)
    redis.call('EXPIRE', item.pKey, cfg.profileTTL)
  end
  if inp.hasQuota == 1 then
    chargeQuota(item.q24Key, item.q10Key, item.qsKey, nowSec, cfg, inp.q24CSV, inp.q10CSV, inp.recSlow, inp.slowMem)
  end
  if useHold == 1 then
    if hd.level > 0 then
      redis.call('HSET', item.holdKey, 'level', hd.level, 'since', hd.since, 'below', hd.below, 'last', nowSec)
      redis.call('EXPIRE', item.holdKey, cfg.profileTTL)
    elseif hd.had then
      redis.call('DEL', item.holdKey)
    end
  end
  table.insert(out, string.format('%.2f', rk.decayedR))
  table.insert(out, string.format('%.2f', rk.newR))
  table.insert(out, string.format('%.2f', rk.netRisk))
  table.insert(out, tostring(rk.newFZ))
  table.insert(out, tostring(rk.acc))
  table.insert(out, tostring(rk.dedup))
  table.insert(out, tostring(rk.finalHits))
  table.insert(out, tostring(rk.finalTS))
  table.insert(out, rk.finalKeys)
  table.insert(out, tostring(hd.level))
  table.insert(out, tostring(hd.since))
  table.insert(out, tostring(hd.below))
end
return out
