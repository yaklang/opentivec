local idx = 1
local function nextArg()
  local v = ARGV[idx]
  idx = idx + 1
  return v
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

local mode = nextArg()
local numPre = tonumber(nextArg())
local preOK = checkPreConditions(numPre)
if preOK == nil then
  return redis.error_reply('ERR unknown precheck op')
end
if not preOK then
  return { 'PRECHECK_FAILED' }
end

local b = numPre
local epochKey = KEYS[b + 1]
local pKey = KEYS[b + 2]
local scoredKey = KEYS[b + 3]
local scoredLiftKey = KEYS[b + 4]
local releaseKey = KEYS[b + 5]
local holdKey = KEYS[b + 6]
local indexKey = KEYS[b + 7]
local newEntityKey = KEYS[b + 8]

local entityPrefix = nextArg()
local entitySuffix = nextArg()
local useHold = tonumber(nextArg())

if mode == 'lift' then
  local nowMsStr = nextArg()
  local liftTTLMs = tonumber(nextArg())
  local oldID = redis.call('HGET', scoredKey, 'id')
  if oldID and oldID ~= '' then
    redis.call('DEL', entityPrefix .. oldID .. entitySuffix)
    redis.call('ZREM', indexKey, oldID)
  end
  if useHold == 1 then
    redis.call('DEL', holdKey)
  end
  if liftTTLMs > 0 then
    redis.call('SET', scoredLiftKey, nowMsStr, 'PX', liftTTLMs)
  end
  return { 'LIFTED', oldID or '' }
end

local host = nextArg()
local tenant = nextArg()
local source = nextArg()
local reason = nextArg()
local nowMs = tonumber(nextArg())
local nowMsStr = tostring(nowMs)
local createdAfter = tonumber(nextArg())
local useEpochKey = tonumber(nextArg())
local epochPrefix = nextArg()
local epochStaticOrSuffix = nextArg()

local epoch = epochStaticOrSuffix
if useEpochKey == 1 then
  local epVal = redis.call('GET', epochKey)
  if epochPrefix ~= '' then
    if not epVal or string.sub(epVal, 1, #epochPrefix) ~= epochPrefix or #epVal <= #epochPrefix then
      return { 'EPOCH_MISMATCH' }
    end
  end
  epoch = (epVal or '') .. epochStaticOrSuffix
end

if redis.call('EXISTS', scoredLiftKey, releaseKey) > 0 then
  if useHold == 1 then
    redis.call('DEL', holdKey)
  end
  return { 'NONE', '', '0', '0' }
end

local old = redis.call('HMGET', scoredKey, 'id', 'epoch', 'created', 'revision')
local revision = nextArg()
if old[1] and old[1] ~= '' then
  local ledger = entityPrefix .. old[1] .. entitySuffix
  local left = redis.call('PTTL', ledger)
  local oldCreated = tonumber(old[3]) or 0
  if left > 0 and old[2] == epoch and oldCreated > createdAfter and
     redis.call('HGET', ledger, 'source') == source and
     redis.call('HGET', ledger, 'host') == host and
     redis.call('HGET', ledger, 'tenant') == tenant then
    return { 'ACTIVE', old[1], tostring(left), tostring(oldCreated) }
  end
  if revision ~= '' and old[4] == revision then
    return { 'CONSUMED', '', '0', '0' }
  end
end

if mode == 'check' or revision == '' then
  return { 'NONE', '', '0', '0' }
end

local minRisk = tonumber(nextArg())
local reqHoldLevel = tonumber(nextArg())
local newEntityID = nextArg()
local ttlMs = tonumber(nextArg())
local idsJSON = nextArg()
local profileTTLSec = tonumber(nextArg())

local curRev = (redis.call('HGET', pKey, 'risk_ts') or '0') .. ':' .. (redis.call('HGET', pKey, 'risk_hits') or '0')
if curRev ~= revision then
  return { 'STALE_REVISION' }
end
if minRisk > 0 and (tonumber(redis.call('HGET', pKey, 'risk')) or 0) < minRisk then
  return { 'GATE_FAILED' }
end
if reqHoldLevel > 0 and useHold == 1 then
  if (tonumber(redis.call('HGET', holdKey, 'level')) or 0) ~= reqHoldLevel then
    return { 'GATE_FAILED' }
  end
end

redis.call('HSET', newEntityKey,
  'scope', host,
  'host', host,
  'tenant', tenant,
  'source', source,
  'reason', reason,
  'level', 1,
  'created_ms', nowMsStr,
  'expires_ms', tostring(nowMs + ttlMs),
  'ids', idsJSON
)
redis.call('PEXPIRE', newEntityKey, ttlMs)
redis.call('ZADD', indexKey, nowMs + ttlMs, newEntityID)
redis.call('ZREMRANGEBYSCORE', indexKey, '-inf', nowMs)
redis.call('HSET', pKey, 'scored_until', tostring(nowMs + ttlMs))
redis.call('HSET', scoredKey, 'id', newEntityID, 'epoch', epoch, 'created', nowMsStr, 'revision', revision)
redis.call('EXPIRE', scoredKey, profileTTLSec)
return { 'CREATED', newEntityID, tostring(ttlMs), nowMsStr }
