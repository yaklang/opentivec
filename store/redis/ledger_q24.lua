-- Shared by ledger_commit.lua and the quota read in ledger.go.
--
-- q24 is a SET of shapes, as older instances expect. index is a HASH of
-- shape -> last seen in unix ms, and expires together with the set. Older
-- instances only refresh the set, so a set outliving its index was last written
-- by one of them. Which member they touched is unknown: until the next write
-- here, every member then counts for as long as the set lives, as it does there.
local function inspectQ24(q24, index, cutoff)
  -- Index first: with equal expiry, the later read can only be lower.
  local indexPTTL = redis.call('PTTL', index)
  local pttl = redis.call('PTTL', q24)
  local info = {
    pttl = pttl,
    olderWrite = pttl == -1 or pttl > indexPTTL,
    stamps = {}, active = {}, expired = {}, count = 0,
  }
  local raw = redis.call('HGETALL', index)
  for j = 1, #raw, 2 do
    info.stamps[raw[j]] = tonumber(raw[j + 1])
  end
  for _, name in ipairs(redis.call('SMEMBERS', q24)) do
    local ts = info.stamps[name] or 0
    if info.olderWrite or ts == 0 or ts > cutoff then
      info.active[name] = ts
      info.count = info.count + 1
    else
      table.insert(info.expired, name)
    end
  end
  return info
end
