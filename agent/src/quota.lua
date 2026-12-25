-- One atomic operation per visitor. Scores are explanations, not probabilities.
-- The agent checks bans and recent CRS blocks in a separate store.
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local window = tonumber(ARGV[1]) * 1000
local limit = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
local count = redis.call('ZCARD', KEYS[1])
local score, flags = -1, 0
-- Scored routes append the limited key and ARGV[4..7] together.
if ARGV[4] then
    score = tonumber(ARGV[4])
    if score > 0 then flags = 1 end
    if count * 4 >= limit * 3 then
        score = score + 45
        flags = flags + 2
    elseif count * 2 >= limit then
        score = score + 25
        flags = flags + 4
    end
    if redis.call('EXISTS', KEYS[2]) == 1 then
        score = score + 25
        flags = flags + 8
    end
    if ARGV[7] == '1' then
        score = score + 40
        flags = flags + 16
    end
    if ARGV[6] == '1' then
        score = 100
        flags = flags + 32
    end
    score = math.min(100, score)
end
if count >= limit then
    if score >= 0 then redis.call('SET', KEYS[2], 1, 'EX', 120) end
    local oldest = redis.call('ZRANGE', KEYS[1], count - limit, count - limit, 'WITHSCORES')
    return {math.max(1, math.ceil((tonumber(oldest[2]) + window - now) / 1000)),score,flags}
end
if score >= 0 and score >= tonumber(ARGV[5]) then return {-2,score,flags} end
redis.call('ZADD', KEYS[1], now, ARGV[3])
redis.call('PEXPIRE', KEYS[1], window)
return {0,score,flags}
