-- Shared by ledger_commit.lua and the quota read in ledger.go.
--
-- q24 is a SET of shapes, as older instances expect. index is a HASH of
-- shape -> last seen in unix ms, and expires together with the set, always less
-- than a full window after the write. Older instances refresh only the set, to a
-- full window, so even in the same millisecond a set they wrote last outlives its
-- index. Which member they touched is unknown: until the next write here, every
-- member then counts for as long as the set lives, as it does there.
local function inspectQ24(q24, index, cutoff)
  -- Before Redis 7 the clock advances inside a script: read both lifetimes in
  -- the same millisecond, since they may differ by only one.
  local indexPTTL, pttl
  repeat
    indexPTTL = redis.call('PTTL', index)
    pttl = redis.call('PTTL', q24)
  until redis.call('PTTL', index) == indexPTTL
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
