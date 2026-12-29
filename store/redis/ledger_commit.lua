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

local function inspectQ10(q10Key, nowSec, q10TTL)
  local raw = redis.call('HGETALL', q10Key)
  local cutoff = nowSec - q10TTL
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

local function countActiveQ24(q24, q24z, cutoff)
  if redis.call('EXISTS', q24) == 0 then
    return 0
  end
  if redis.call('EXISTS', q24z) == 0 then
    return redis.call('SCARD', q24)
  end
  local members = redis.call('SMEMBERS', q24)
  local count = 0
  for _, m in ipairs(members) do
    local sc = redis.call('ZSCORE', q24z, m)
    if sc == false or tonumber(sc) > cutoff then
      count = count + 1
    end
  end
  return count
end

local function chargeQuota(q24, q24z, q10, qs, nowSec, cfg, q24CSV, q10CSV, recSlow, slowMem, q10Info)
  if q24CSV ~= '' then
    local existingQ24PTTL = redis.call('PTTL', q24)
    local existingQ24zPTTL = redis.call('PTTL', q24z)
    local untrackedCount = 0
    if existingQ24PTTL == -2 then
      if existingQ24zPTTL ~= -2 then
        redis.call('DEL', q24z)
        existingQ24zPTTL = -2
      end
    else
      local setMembers = redis.call('SMEMBERS', q24)
      local inSet = {}
      local untracked = {}
      for _, m in ipairs(setMembers) do
        inSet[m] = true
        if redis.call('ZSCORE', q24z, m) == false then
          table.insert(untracked, m)
        end
      end
      if existingQ24zPTTL ~= -2 then
        local zMembers = redis.call('ZRANGE', q24z, 0, -1)
        for _, m in ipairs(zMembers) do
          if not inSet[m] then
            redis.call('ZREM', q24z, m)
          end
        end
      end
      untrackedCount = #untracked
      if untrackedCount > 0 then
        local legacyScore
        if existingQ24PTTL == -1 then
          legacyScore = nowSec
        elseif existingQ24PTTL > 0 then
          local cappedMs = math.min(cfg.q24TTL * 1000, existingQ24PTTL)
          local remSec = math.ceil(cappedMs / 1000)
          legacyScore = nowSec - math.max(0, cfg.q24TTL - remSec)
        else
          legacyScore = nowSec - cfg.q24TTL
        end
        if legacyScore > nowSec - cfg.q24TTL then
          for _, m in ipairs(untracked) do
            redis.call('ZADD', q24z, legacyScore, m)
          end
        else
          for _, m in ipairs(untracked) do
            redis.call('SREM', q24, m)
          end
        end
      end
      local cutoff = nowSec - cfg.q24TTL
      local expired = redis.call('ZRANGEBYSCORE', q24z, '-inf', cutoff)
      if #expired > 0 then
        redis.call('ZREMRANGEBYSCORE', q24z, '-inf', cutoff)
        for _, m in ipairs(expired) do
          redis.call('SREM', q24, m)
        end
      end
    end
    local prevNewest = redis.call('ZREVRANGE', q24z, 0, 0, 'WITHSCORES')
    local prevMaxScore = nil
    if #prevNewest >= 2 then
      prevMaxScore = tonumber(prevNewest[2])
    end
    local card = redis.call('ZCARD', q24z)
    local extendedExpiry = false
    for item in string.gmatch(q24CSV, '[^,]+') do
      local existing = redis.call('ZSCORE', q24z, item)
      if existing ~= false then
        local existingScore = tonumber(existing)
        if existingScore == nil or nowSec > existingScore then
          redis.call('ZADD', q24z, nowSec, item)
          redis.call('SADD', q24, item)
          if prevMaxScore == nil or nowSec >= prevMaxScore then
            extendedExpiry = true
          end
        elseif nowSec == existingScore then
          redis.call('SADD', q24, item)
          if prevMaxScore == nil or nowSec >= prevMaxScore then
            extendedExpiry = true
          end
        end
      elseif card < cfg.maxQuotaMem then
        redis.call('ZADD', q24z, nowSec, item)
        redis.call('SADD', q24, item)
        card = card + 1
        if prevMaxScore == nil or nowSec >= prevMaxScore then
          extendedExpiry = true
        end
      end
    end
    local newest = redis.call('ZREVRANGE', q24z, 0, 0, 'WITHSCORES')
    if #newest >= 2 then
      local maxScore = tonumber(newest[2]) or nowSec
      local maxTTLMs = cfg.q24TTL * 1000
      local ttlMs = math.floor(maxScore + cfg.q24TTL - nowSec) * 1000
      if ttlMs < 1 then ttlMs = 1 end
      if ttlMs > maxTTLMs then ttlMs = maxTTLMs end
      if extendedExpiry then
        redis.call('PEXPIRE', q24z, ttlMs)
        redis.call('PEXPIRE', q24, ttlMs)
      else
        local preservedPTTL = nil
        if untrackedCount > 0 then
          if existingQ24PTTL > 0 then
            preservedPTTL = existingQ24PTTL
          end
        else
          if existingQ24zPTTL > 0 then
            preservedPTTL = existingQ24zPTTL
          end
          if existingQ24PTTL > 0 and (preservedPTTL == nil or existingQ24PTTL < preservedPTTL) then
            preservedPTTL = existingQ24PTTL
          end
        end
        if preservedPTTL ~= nil and preservedPTTL <= ttlMs then
          if existingQ24zPTTL ~= preservedPTTL then
            redis.call('PEXPIRE', q24z, preservedPTTL)
          end
          if existingQ24PTTL ~= preservedPTTL then
            redis.call('PEXPIRE', q24, preservedPTTL)
          end
        else
          redis.call('PEXPIRE', q24z, ttlMs)
          redis.call('PEXPIRE', q24, ttlMs)
        end
      end
    else
      redis.call('DEL', q24z, q24)
    end
  end
  if q10CSV ~= '' then
    local remPTTL = redis.call('PTTL', q10)
    local info = q10Info or inspectQ10(q10, nowSec, cfg.q10TTL)
    for _, k in ipairs(info.expired) do
      redis.call('HDEL', q10, k)
    end
    local active = info.active
    local activeCount = info.count
    if #info.legacy > 0 then
      local inferredTS
      if remPTTL == -1 then
        inferredTS = nowSec
      elseif remPTTL > 0 then
        local cappedMs = math.min(cfg.q10TTL * 1000, remPTTL)
        local remSec = math.ceil(cappedMs / 1000)
        inferredTS = nowSec - math.max(0, cfg.q10TTL - remSec)
      else
        inferredTS = nowSec - cfg.q10TTL
      end
      local cutoff = nowSec - cfg.q10TTL
      if inferredTS <= cutoff then
        for _, k in ipairs(info.legacy) do
          redis.call('HDEL', q10, k)
          active[k] = nil
          activeCount = activeCount - 1
        end
      else
        if inferredTS <= 1 then
          inferredTS = 2
        end
        local legacyStr = string.format('%.0f', inferredTS)
        for _, k in ipairs(info.legacy) do
          redis.call('HSET', q10, k, legacyStr)
          active[k] = legacyStr
        end
      end
    end
    local prevMaxTS = nil
    for _, v in pairs(active) do
      local ts = tonumber(v)
      if ts and (prevMaxTS == nil or ts > prevMaxTS) then
        prevMaxTS = ts
      end
    end
    local nowTS = nowSec
    if nowTS <= 1 then
      nowTS = 2
    end
    local nowTSStr = string.format('%.0f', nowTS)
    local extendedExpiry = false
    for item in string.gmatch(q10CSV, '[^,]+') do
      local existing = active[item]
      if existing ~= nil then
        local existingTS = tonumber(existing)
        if existingTS == nil or nowTS > existingTS then
          redis.call('HSET', q10, item, nowTSStr)
          active[item] = nowTSStr
          if prevMaxTS == nil or nowTS >= prevMaxTS then
            extendedExpiry = true
          end
        elseif nowTS == existingTS then
          if prevMaxTS == nil or nowTS >= prevMaxTS then
            extendedExpiry = true
          end
        end
      elseif activeCount < cfg.maxQuotaMem then
        redis.call('HSET', q10, item, nowTSStr)
        active[item] = nowTSStr
        activeCount = activeCount + 1
        if prevMaxTS == nil or nowTS >= prevMaxTS then
          extendedExpiry = true
        end
      end
    end
    if activeCount <= 0 then
      redis.call('DEL', q10)
    else
      local maxTS = nil
      for _, v in pairs(active) do
        local ts = tonumber(v)
        if ts and (maxTS == nil or ts > maxTS) then
          maxTS = ts
        end
      end
      local maxTTLMs = cfg.q10TTL * 1000
      local ttlMs = maxTTLMs
      if maxTS ~= nil then
        ttlMs = math.floor(maxTS + cfg.q10TTL - nowSec) * 1000
      end
      if ttlMs < 1 then ttlMs = 1 end
      if ttlMs > maxTTLMs then ttlMs = maxTTLMs end
      if not (not extendedExpiry and remPTTL > 0 and remPTTL <= ttlMs) then
        redis.call('PEXPIRE', q10, ttlMs)
      end
    end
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
    q10Info = inspectQ10(q10Key, nowSec, cfg.q10TTL)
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
    local q24Count = countActiveQ24(q24Key, q24zKey, nowSec - cfg.q24TTL)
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
    chargeQuota(item.q24Key, item.q24zKey, item.q10Key, item.qsKey, nowSec, cfg, inp.q24CSV, inp.q10CSV, inp.recSlow, inp.slowMem, item.q10Info)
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
