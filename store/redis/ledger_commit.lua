local idx = 1
local function nextArg()
  local v = ARGV[idx]
  idx = idx + 1
  return v
end

local function isFinite(x)
  return x ~= nil and x == x and x ~= math.huge and x ~= -math.huge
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

local function keyTypeOK(key, expected)
  local actual = redis.call('TYPE', key).ok
  return actual == 'none' or actual == expected
end

local function checkPreConditions(n)
  for j = 1, n do
    local op = nextArg()
    local field = nextArg()
    local expected = nextArg()
    if op == 'hexists_zero' then
      if not keyTypeOK(KEYS[j], 'hash') then
        return 'WRONGTYPE'
      end
      if redis.call('HEXISTS', KEYS[j], field) == 1 then
        return false
      end
    elseif op == 'get_eq' then
      if not keyTypeOK(KEYS[j], 'string') then
        return 'WRONGTYPE'
      end
      if redis.call('GET', KEYS[j]) ~= expected then
        return false
      end
    elseif op == 'get_prefix' then
      if not keyTypeOK(KEYS[j], 'string') then
        return 'WRONGTYPE'
      end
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

local function readPairs(n)
  local pairsList = {}
  for j = 1, n do
    local k = nextArg()
    local v = nextArg()
    table.insert(pairsList, { k, v })
  end
  return pairsList
end

local function matchHashPairs(key, pairsList)
  if redis.call('HLEN', key) ~= #pairsList then
    return false
  end
  for j = 1, #pairsList do
    if redis.call('HGET', key, pairsList[j][1]) ~= pairsList[j][2] then
      return false
    end
  end
  return true
end

local MAX_INT64 = '9223372036854775807'
local MAX_SAFE_INT = '9007199254740991'

local function parseOptionalUint64(raw, maxStr)
  if raw == false or raw == nil then
    return true, 0, '0'
  end
  if raw == '0' then
    return true, 0, '0'
  end
  if not string.match(raw, '^[1-9]%d*$') then
    return false, 0, ''
  end
  local limit = maxStr or MAX_INT64
  if #raw > #limit or (#raw == #limit and raw > limit) then
    return false, 0, ''
  end
  return true, tonumber(raw), raw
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

local function inspectQ10(q10Key, nowMs, ttlMs)
  local raw = redis.call('HGETALL', q10Key)
  local cutoff = nowMs - ttlMs
  local active = {}
  local activeCount = 0
  local expired = {}
  local legacy = {}
  for j = 1, #raw, 2 do
    local k = raw[j]
    local v = raw[j + 1]
    if v == '1' then
      active[k] = v
      activeCount = activeCount + 1
      table.insert(legacy, k)
    else
      local ok, ts = parseOptionalUint64(v, MAX_SAFE_INT)
      if not ok or ts <= 0 then
        return nil
      end
      if ts > cutoff then
        active[k] = v
        activeCount = activeCount + 1
      else
        table.insert(expired, k)
      end
    end
  end
  return { active = active, count = activeCount, expired = expired, legacy = legacy }
end

local function matchActiveQ10(info, pairsList)
  if info.count ~= #pairsList then
    return false
  end
  for j = 1, #pairsList do
    if info.active[pairsList[j][1]] ~= pairsList[j][2] then
      return false
    end
  end
  return true
end

-- The index is kept one window longer than the set. A set that outlives it was
-- last written by an older instance after every indexed timestamp had expired,
-- so the index no longer describes the set.
local function q24IndexUsable(setPTTL, indexPTTL)
  return indexPTTL ~= -2 and not (indexPTTL >= 0 and setPTTL >= indexPTTL)
end

-- Keep in sync with quota24hCountLua and countActiveQ24Go.
local function countActiveQ24(q24, q24z, cutoff)
  local setPTTL = redis.call('PTTL', q24)
  if setPTTL == -2 then
    return 0
  end
  if not q24IndexUsable(setPTTL, redis.call('PTTL', q24z)) then
    return redis.call('SCARD', q24)
  end
  local count = 0
  for _, m in ipairs(redis.call('SMEMBERS', q24)) do
    local sc = redis.call('ZSCORE', q24z, m)
    if sc == false or tonumber(sc) > cutoff then
      count = count + 1
    end
  end
  -- A live set was written within the window, so at least one member is active.
  return math.max(1, count)
end

local function fmtMs(ms)
  return string.format('%.0f', ms)
end

-- Time of the last write that refreshed a key's TTL to a full window.
local function lastWriteMs(pttl, nowMs, ttlMs)
  if pttl == -1 then
    return nowMs
  end
  return math.min(nowMs, nowMs + pttl - ttlMs)
end

-- Remaining key lifetime: until the newest member expires. Without a newer
-- member, the current lifetime is never extended.
local function quotaPTTL(newest, prevNewest, pttl, nowMs, ttlMs)
  local ttl = math.min(ttlMs, newest + ttlMs - nowMs)
  if prevNewest ~= nil and newest <= prevNewest and pttl > 0 then
    ttl = math.min(ttl, pttl)
  end
  return math.max(1, ttl)
end

-- Brings the index in line with the set, including writes made by older
-- instances that only know the set, then drops expired members from both.
local function syncQ24(q24, q24z, pttl, nowMs, ttlMs)
  if not q24IndexUsable(pttl, redis.call('PTTL', q24z)) then
    redis.call('DEL', q24z)
  end
  local lastWrite = lastWriteMs(pttl, nowMs, ttlMs)
  local untracked = {}
  for _, m in ipairs(redis.call('SMEMBERS', q24)) do
    untracked[m] = true
  end
  local newest, newestScore = nil, nil
  local indexed = redis.call('ZRANGE', q24z, 0, -1, 'WITHSCORES')
  for j = 1, #indexed, 2 do
    if untracked[indexed[j]] then
      untracked[indexed[j]] = nil
      newest, newestScore = indexed[j], tonumber(indexed[j + 1])
    else
      redis.call('ZREM', q24z, indexed[j])
    end
  end
  if next(untracked) ~= nil then
    for m in pairs(untracked) do
      redis.call('ZADD', q24z, fmtMs(lastWrite), m)
    end
  elseif newest and lastWrite > newestScore then
    -- An older instance refreshed an indexed member without saying which one.
    redis.call('ZADD', q24z, fmtMs(lastWrite), newest)
  end
  local cutoff = fmtMs(nowMs - ttlMs)
  for _, m in ipairs(redis.call('ZRANGEBYSCORE', q24z, '-inf', cutoff)) do
    redis.call('SREM', q24, m)
  end
  redis.call('ZREMRANGEBYSCORE', q24z, '-inf', cutoff)
end

local function newestQ24(q24z)
  return tonumber(redis.call('ZREVRANGE', q24z, 0, 0, 'WITHSCORES')[2])
end

local function chargeQ24(q24, q24z, csv, nowMs, ttlMs, maxMembers)
  local pttl = redis.call('PTTL', q24)
  if pttl == -2 then
    redis.call('DEL', q24z)
  else
    syncQ24(q24, q24z, pttl, nowMs, ttlMs)
  end
  local prevNewest = newestQ24(q24z)
  local card = redis.call('ZCARD', q24z)
  for item in string.gmatch(csv, '[^,]+') do
    local score = redis.call('ZSCORE', q24z, item)
    if score == false then
      if card < maxMembers then
        redis.call('ZADD', q24z, fmtMs(nowMs), item)
        redis.call('SADD', q24, item)
        card = card + 1
      end
    elseif nowMs > tonumber(score) then
      redis.call('ZADD', q24z, fmtMs(nowMs), item)
    end
  end
  local newest = newestQ24(q24z)
  if newest == nil then
    redis.call('DEL', q24, q24z)
    return
  end
  local ttl = quotaPTTL(newest, prevNewest, pttl, nowMs, ttlMs)
  redis.call('PEXPIRE', q24, fmtMs(ttl))
  redis.call('PEXPIRE', q24z, fmtMs(ttl + ttlMs))
end

local function newestQ10(active)
  local newest = nil
  for _, v in pairs(active) do
    local ts = tonumber(v)
    if newest == nil or ts > newest then
      newest = ts
    end
  end
  return newest
end

local function chargeQ10(q10, csv, info, nowMs, ttlMs, maxMembers)
  local pttl = redis.call('PTTL', q10)
  local active, count = info.active, info.count
  for _, k in ipairs(info.expired) do
    redis.call('HDEL', q10, k)
  end
  if #info.legacy > 0 then
    local lastWrite = lastWriteMs(pttl, nowMs, ttlMs)
    for _, k in ipairs(info.legacy) do
      if lastWrite > nowMs - ttlMs then
        -- '1' marks members written by older instances.
        active[k] = fmtMs(math.max(2, lastWrite))
        redis.call('HSET', q10, k, active[k])
      else
        active[k] = nil
        count = count - 1
        redis.call('HDEL', q10, k)
      end
    end
  end
  local prevNewest = newestQ10(active)
  local ts = math.max(2, nowMs)
  for item in string.gmatch(csv, '[^,]+') do
    local existing = active[item]
    if existing == nil and count < maxMembers then
      count = count + 1
      active[item] = fmtMs(ts)
      redis.call('HSET', q10, item, active[item])
    elseif existing ~= nil and ts > tonumber(existing) then
      active[item] = fmtMs(ts)
      redis.call('HSET', q10, item, active[item])
    end
  end
  local newest = newestQ10(active)
  if newest == nil then
    redis.call('DEL', q10)
    return
  end
  redis.call('PEXPIRE', q10, fmtMs(quotaPTTL(newest, prevNewest, pttl, nowMs, ttlMs)))
end

local function chargeQuota(q24, q24z, q10, qs, nowSec, nowMs, cfg, q24CSV, q10CSV, recSlow, slowMem, q10Info)
  if q24CSV ~= '' then
    chargeQ24(q24, q24z, q24CSV, nowMs, cfg.q24TTL * 1000, cfg.maxQuotaMem)
  end
  if q10CSV ~= '' then
    chargeQ10(q10, q10CSV, q10Info, nowMs, cfg.q10TTL * 1000, cfg.maxQuotaMem)
  end
  if recSlow == 1 then
    redis.call('ZREMRANGEBYSCORE', qs, '-inf', nowSec - cfg.qsTTL)
    redis.call('ZADD', qs, nowSec, slowMem)
    redis.call('ZREMRANGEBYRANK', qs, 0, -cfg.maxQuotaMem - 1)
    redis.call('EXPIRE', qs, math.max(1, cfg.qsTTL))
  end
end

local function checkQuotaTypes(q24, q24z, q10, qs)
  return keyTypeOK(q24, 'set') and keyTypeOK(q24z, 'zset') and keyTypeOK(q10, 'hash') and keyTypeOK(qs, 'zset')
end

local function advanceHold(holdKey, netHundredths, nowSec, cfg)
  local state = redis.call('HMGET', holdKey, 'level', 'since', 'below', 'last')
  local had = state[1] ~= false
  local ok1, level = parseOptionalUint64(state[1], MAX_SAFE_INT)
  local ok2, since = parseOptionalUint64(state[2], MAX_SAFE_INT)
  local ok3, below = parseOptionalUint64(state[3], MAX_SAFE_INT)
  local ok4, last = parseOptionalUint64(state[4], MAX_SAFE_INT)
  if not ok1 or not ok2 or not ok3 or not ok4 then
    return nil
  end
  if level > 3 or last > nowSec then
    return nil
  end
  if level > 0 and (since <= 0 or since > last or below > last) then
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
  local prevR = 0
  if prof[1] ~= false and prof[1] ~= '' then
    prevR = tonumber(prof[1])
    if not isFinite(prevR) then
      return nil, 'ERR non-finite persisted risk'
    end
  end
  local tsOK, prevTS = parseOptionalUint64(prof[2], MAX_SAFE_INT)
  local fzOK, prevFZ = parseOptionalUint64(prof[3], MAX_SAFE_INT)
  if not tsOK or not fzOK then
    return nil, 'ERR invalid persisted risk timestamp'
  end
  local hitsOK, _, prevHitsStr = parseOptionalUint64(prof[4], MAX_INT64)
  if not hitsOK then
    return nil, 'ERR invalid persisted risk_hits'
  end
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

  local finalTS = prevTS
  if acc == 1 then
    if prevHitsStr == '9223372036854775807' then
      return nil, 'ERR risk_hits integer overflow'
    end
    finalTS = nowSec
  end

  local decayedR = round2(decayed)
  local newRRounded = round2(newR)
  local netRisk = round2(newRRounded - inp.deduction)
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
    prevHitsStr = prevHitsStr,
    finalTS = finalTS,
  }, nil
end

local numPre = tonumber(nextArg())
local preOK = checkPreConditions(numPre)
if preOK == nil then
  return redis.error_reply('ERR unknown precheck op')
end
if preOK == 'WRONGTYPE' then
  return redis.error_reply('WRONGTYPE precheck key')
end
if not preOK then
  return { 'PRECHECK_FAILED' }
end

local nowSec = tonumber(nextArg())
local nowMs = tonumber(nextArg())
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
  profileTTL = math.max(1, tonumber(nextArg()) or 1),
  q24TTL = math.max(1, tonumber(nextArg()) or 1),
  q10TTL = math.max(1, tonumber(nextArg()) or 1),
  qsTTL = math.max(1, tonumber(nextArg()) or 1),
  maxQuotaMem = tonumber(nextArg()),
  entry = { tonumber(nextArg()), tonumber(nextArg()), tonumber(nextArg()) },
  exit = { tonumber(nextArg()), tonumber(nextArg()), tonumber(nextArg()) },
  holdCooldown = tonumber(nextArg()),
}

if not isFinite(cfg.hlLow) or not isFinite(cfg.hlHigh) or not isFinite(cfg.rHighSplit) or
   not isFinite(cfg.freezeMinE) or not isFinite(cfg.maxRisk) or not isFinite(cfg.alphaLow) or
   not isFinite(cfg.alphaHigh) or not isFinite(cfg.alphaSplit) or not isFinite(cfg.netResMin) then
  return redis.error_reply('ERR non-finite policy parameter')
end
cfg.maxRisk = math.max(0.01, math.floor(cfg.maxRisk * 100 + 1e-9) / 100)

local numTargets = tonumber(nextArg())
local seenProfiles = {}
local plan = {}
for t = 0, numTargets - 1 do
  local base = numPre + t * 6
  local pKey = KEYS[base + 1]
  local q24Key = KEYS[base + 2]
  local q24zKey = KEYS[base + 3]
  local q10Key = KEYS[base + 4]
  local qsKey = KEYS[base + 5]
  local holdKey = KEYS[base + 6]
  if seenProfiles[pKey] then
    return { 'DUPLICATE_TARGET' }
  end
  seenProfiles[pKey] = true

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
  if not isFinite(inp.trust) or not isFinite(inp.deduction) or not isFinite(inp.riskScore) then
    return redis.error_reply('ERR non-finite target input')
  end

  local hasExpProf = tonumber(nextArg())
  local expProfPairs = nil
  if hasExpProf == 1 then
    expProfPairs = readPairs(tonumber(nextArg()))
  end
  local hasExpQuota = tonumber(nextArg())
  local hasExpQ10, expQ10Pairs, expQ24, expS24, expS7d = 0, nil, 0, 0, 0
  if hasExpQuota == 1 then
    hasExpQ10 = tonumber(nextArg())
    if hasExpQ10 == 1 then
      expQ10Pairs = readPairs(tonumber(nextArg()))
    end
    expQ24 = tonumber(nextArg())
    expS24 = tonumber(nextArg())
    expS7d = tonumber(nextArg())
  end

  if not keyTypeOK(pKey, 'hash') then
    return redis.error_reply('WRONGTYPE entity profile ledger')
  end
  if useHold == 1 and not keyTypeOK(holdKey, 'hash') then
    return redis.error_reply('WRONGTYPE entity hold ledger')
  end
  if (inp.hasQuota == 1 or hasExpQuota == 1) and not checkQuotaTypes(q24Key, q24zKey, q10Key, qsKey) then
    return redis.error_reply('WRONGTYPE entity quota ledger')
  end

  local q10Info = nil
  if hasExpQ10 == 1 or (inp.hasQuota == 1 and inp.q10CSV ~= '') then
    q10Info = inspectQ10(q10Key, nowMs, cfg.q10TTL * 1000)
    if not q10Info then
      return redis.error_reply('ERR invalid persisted q10 timestamp')
    end
  end

  if hasExpProf == 1 and not matchHashPairs(pKey, expProfPairs) then
    return { 'CONFLICT' }
  end
  if hasExpQuota == 1 then
    if hasExpQ10 == 1 and not matchActiveQ10(q10Info, expQ10Pairs) then
      return { 'CONFLICT' }
    end
    local q24Count = countActiveQ24(q24Key, q24zKey, nowMs - cfg.q24TTL * 1000)
    if q24Count ~= expQ24 or
       redis.call('ZCOUNT', qsKey, nowSec - cfg.q24TTL, '+inf') ~= expS24 or
       redis.call('ZCOUNT', qsKey, nowSec - cfg.qsTTL, '+inf') ~= expS7d then
      return { 'CONFLICT' }
    end
  end

  local rk, rkErr = computeRisk(pKey, inp, nowSec, cfg)
  if rkErr then
    return redis.error_reply(rkErr)
  end
  local hd = { level = 0, since = 0, below = 0, had = false }
  if useHold == 1 then
    hd = advanceHold(holdKey, rk.netHundredths, nowSec, cfg)
    if not hd then
      return { 'HOLD_INVALID' }
    end
  end
  table.insert(plan, { pKey = pKey, q24Key = q24Key, q24zKey = q24zKey, q10Key = q10Key, qsKey = qsKey, holdKey = holdKey, inp = inp, rk = rk, hd = hd, q10Info = q10Info })
end

local out = { 'OK' }
for _, item in ipairs(plan) do
  local rk, hd, inp = item.rk, item.hd, item.inp
  local finalHitsStr = rk.prevHitsStr
  if rk.acc == 1 then
    redis.call('HSET', item.pKey,
      'v', '1',
      'risk', string.format('%.2f', rk.newR),
      'risk_ts', tostring(nowSec),
      'risk_fz', string.format('%.0f', rk.newFZ),
      'updated_at', tostring(nowSec)
    )
    if rk.writeKeys then
      redis.call('HSET', item.pKey, 'risk_keys', rk.writeKeys)
    end
    redis.call('HINCRBY', item.pKey, 'risk_hits', 1)
    finalHitsStr = redis.call('HGET', item.pKey, 'risk_hits') or '0'
    redis.call('EXPIRE', item.pKey, cfg.profileTTL)
  end
  if inp.hasQuota == 1 then
    chargeQuota(item.q24Key, item.q24zKey, item.q10Key, item.qsKey, nowSec, nowMs, cfg, inp.q24CSV, inp.q10CSV, inp.recSlow, inp.slowMem, item.q10Info)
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
  table.insert(out, string.format('%.0f', rk.newFZ))
  table.insert(out, tostring(rk.acc))
  table.insert(out, tostring(rk.dedup))
  table.insert(out, finalHitsStr)
  table.insert(out, string.format('%.0f', rk.finalTS))
  table.insert(out, rk.finalKeys)
  table.insert(out, tostring(hd.level))
  table.insert(out, tostring(hd.since))
  table.insert(out, tostring(hd.below))
end
return out
