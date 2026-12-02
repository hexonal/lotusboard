<?php

namespace App\Services;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Redis;

class AliveIpService
{
    public const HASH_KEY_PREFIX = 'ALIVE_IP_HASH_USER_';
    public const LEGACY_CACHE_PREFIX = 'ALIVE_IP_USER_';
    public const STALE_SECONDS = 100;
    public const TTL_SECONDS = 120;

    /**
     * Batch Lua script: atomically HSETs the reporting node's IP list per user hash,
     * prunes stale node fields (> stale seconds), recalculates _alive_ip (mode 0 = total,
     * mode 1 = unique IP deduplication across nodes), and refreshes hash TTL.
     */
    public const BATCH_UPDATE_LUA = <<<'LUA'
local nodeField = ARGV[1]
local now = tonumber(ARGV[2])
local stale = tonumber(ARGV[3])
local mode = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local counts = {}

for idx = 1, #KEYS do
    local key = KEYS[idx]
    local payload = ARGV[5 + idx]
    redis.call('HSET', key, nodeField, payload)
    local all = redis.call('HGETALL', key)
    local count = 0
    local ipset = {}
    local staleFields = {}

    for i = 1, #all, 2 do
        local f = all[i]
        if f ~= '_alive_ip' then
            local ok, obj = pcall(cjson.decode, all[i + 1])
            if not ok or type(obj) ~= 'table' or (now - (tonumber(obj.lastupdateAt) or 0) > stale) then
                table.insert(staleFields, f)
            else
                local ips = obj.aliveips
                if type(ips) == 'table' then
                    if mode == 1 then
                        for _, item in ipairs(ips) do
                            local ip = tostring(item):match('^([^_]+)') or tostring(item)
                            if not ipset[ip] then
                                ipset[ip] = true
                                count = count + 1
                            end
                        end
                    else
                        count = count + #ips
                    end
                end
            end
        end
    end

    for _, sf in ipairs(staleFields) do
        redis.call('HDEL', key, sf)
    end
    redis.call('HSET', key, '_alive_ip', tostring(count))
    redis.call('EXPIRE', key, ttl)
    counts[idx] = count
end

return counts
LUA;

    public static function usesRedisHash(): bool
    {
        return config('cache.default') === 'redis';
    }

    /**
     * Record online IPs reported by a single node for many users.
     * Uses lock-free Redis Hash + batched atomic Lua on Redis cache; falls back to Cache::lock on non-Redis drivers.
     */
    public static function recordBatch(string $nodeType, $nodeId, array $data, int $deviceLimitMode, ?int $now = null): void
    {
        $updateAt = $now ?? time();
        $nodeField = $nodeType . $nodeId;

        $normalized = [];
        foreach ($data as $uid => $ips) {
            if (!is_numeric($uid) || !is_array($ips)) {
                continue;
            }
            $normalized[(int)$uid] = array_values($ips);
        }
        if (empty($normalized)) {
            return;
        }

        if (!self::usesRedisHash()) {
            self::recordBatchLegacyCache($nodeField, $normalized, $updateAt, $deviceLimitMode);
            return;
        }

        foreach (array_chunk($normalized, 200, true) as $chunk) {
            $keys = [];
            $payloads = [];
            foreach ($chunk as $uid => $ips) {
                $keys[] = self::HASH_KEY_PREFIX . $uid;
                $payloads[] = json_encode([
                    'aliveips' => $ips,
                    'lastupdateAt' => $updateAt,
                ], JSON_UNESCAPED_SLASHES);
            }
            $args = array_merge(
                $keys,
                [$nodeField, $updateAt, self::STALE_SECONDS, $deviceLimitMode, self::TTL_SECONDS],
                $payloads
            );
            try {
                Redis::eval(self::BATCH_UPDATE_LUA, count($keys), ...$args);
            } catch (\Throwable $e) {
                // Fallback to per-key eval (e.g. Redis Cluster CROSSSLOT)
                foreach ($keys as $idx => $key) {
                    Redis::eval(
                        self::BATCH_UPDATE_LUA,
                        1,
                        $key,
                        $nodeField,
                        $updateAt,
                        self::STALE_SECONDS,
                        $deviceLimitMode,
                        self::TTL_SECONDS,
                        $payloads[$idx]
                    );
                }
            }
        }
    }

    /**
     * Fetch [uid => alive_ip_count] for many users in a single Redis pipeline RTT.
     *
     * @param int[] $userIds
     * @return array<int,int>
     */
    public static function getAliveCounts(array $userIds): array
    {
        $ids = array_values(array_unique(array_map('intval', $userIds)));
        if (empty($ids)) {
            return [];
        }

        $alive = [];
        $missingIds = [];

        if (self::usesRedisHash()) {
            $results = Redis::pipeline(function ($pipe) use ($ids) {
                foreach ($ids as $uid) {
                    $pipe->hget(self::HASH_KEY_PREFIX . $uid, '_alive_ip');
                }
            });
            foreach ($ids as $idx => $uid) {
                $val = $results[$idx] ?? null;
                if ($val !== null && $val !== false && is_numeric($val)) {
                    $alive[$uid] = (int)$val;
                } else {
                    $missingIds[] = $uid;
                }
            }
        } else {
            $missingIds = $ids;
        }

        // Rolling-upgrade / non-Redis fallback for any keys not found in Redis Hash
        if (!empty($missingIds)) {
            $keys = [];
            $idMap = [];
            foreach ($missingIds as $uid) {
                $k = self::LEGACY_CACHE_PREFIX . $uid;
                $keys[] = $k;
                $idMap[$k] = $uid;
            }
            $legacy = Cache::many($keys);
            if (is_array($legacy)) {
                foreach ($legacy as $k => $entry) {
                    if (is_array($entry) && isset($entry['alive_ip'])) {
                        $alive[$idMap[$k]] = (int)$entry['alive_ip'];
                    }
                }
            }
        }

        return $alive;
    }

    /**
     * Fetch full alive IP structure for a single user (compatible with legacy ALIVE_IP_USER_{uid} format).
     */
    public static function getUserAlive(int $userId): ?array
    {
        $batch = self::getUsersAlive([$userId]);
        return $batch[$userId] ?? null;
    }

    /**
     * Batch-fetch full alive IP structures for many users (avoids N+1 in Admin UserController).
     *
     * @param int[] $userIds
     * @return array<int,array>
     */
    public static function getUsersAlive(array $userIds): array
    {
        $ids = array_values(array_unique(array_map('intval', $userIds)));
        if (empty($ids)) {
            return [];
        }

        $out = [];
        $missingIds = [];

        if (self::usesRedisHash()) {
            $results = Redis::pipeline(function ($pipe) use ($ids) {
                foreach ($ids as $uid) {
                    $pipe->hgetall(self::HASH_KEY_PREFIX . $uid);
                }
            });
            $now = time();
            foreach ($ids as $idx => $uid) {
                $hash = $results[$idx] ?? null;
                if (is_array($hash) && !empty($hash)) {
                    $parsed = self::decodeHashEntry($hash, $now);
                    if ($parsed !== null) {
                        $out[$uid] = $parsed;
                        continue;
                    }
                }
                $missingIds[] = $uid;
            }
        } else {
            $missingIds = $ids;
        }

        if (!empty($missingIds)) {
            $keys = [];
            $idMap = [];
            foreach ($missingIds as $uid) {
                $k = self::LEGACY_CACHE_PREFIX . $uid;
                $keys[] = $k;
                $idMap[$k] = $uid;
            }
            $legacy = Cache::many($keys);
            if (is_array($legacy)) {
                foreach ($legacy as $k => $entry) {
                    if (is_array($entry) && isset($entry['alive_ip'])) {
                        $out[$idMap[$k]] = $entry;
                    }
                }
            }
        }

        return $out;
    }

    public static function decodeHashEntry(array $hash, ?int $now = null): ?array
    {
        $now = $now ?? time();
        $result = [];
        $hasCount = array_key_exists('_alive_ip', $hash) && is_numeric($hash['_alive_ip']);
        $count = $hasCount ? (int)$hash['_alive_ip'] : 0;

        foreach ($hash as $field => $rawVal) {
            if ($field === '_alive_ip') {
                continue;
            }
            $decoded = is_string($rawVal) ? json_decode($rawVal, true) : $rawVal;
            if (!is_array($decoded) || !isset($decoded['aliveips']) || !is_array($decoded['aliveips'])) {
                continue;
            }
            if ($now - (int)($decoded['lastupdateAt'] ?? 0) > self::STALE_SECONDS) {
                continue;
            }
            $result[$field] = [
                'aliveips' => $decoded['aliveips'],
                'lastupdateAt' => (int)($decoded['lastupdateAt'] ?? $now),
            ];
            if (!$hasCount) {
                $count += count($decoded['aliveips']);
            }
        }

        if (empty($result) && !$hasCount) {
            return null;
        }
        $result['alive_ip'] = $count;
        return $result;
    }

    private static function recordBatchLegacyCache(string $nodeField, array $normalized, int $updateAt, int $deviceLimitMode): void
    {
        foreach ($normalized as $uid => $ips) {
            $key = self::LEGACY_CACHE_PREFIX . $uid;
            try {
                Cache::lock('LOCK_' . $key, 5)->block(2, function () use ($key, $nodeField, $ips, $updateAt, $deviceLimitMode) {
                    $ipsArray = Cache::get($key) ?? [];
                    if (!is_array($ipsArray)) {
                        $ipsArray = [];
                    }
                    $ipsArray[$nodeField] = [
                        'aliveips' => $ips,
                        'lastupdateAt' => $updateAt,
                    ];
                    foreach ($ipsArray as $nodetypeid => $oldips) {
                        if ($nodetypeid !== 'alive_ip' && is_array($oldips) && ($updateAt - ($oldips['lastupdateAt'] ?? 0) > self::STALE_SECONDS)) {
                            unset($ipsArray[$nodetypeid]);
                        }
                    }

                    $count = 0;
                    if ($deviceLimitMode === 1) {
                        $ipmap = [];
                        foreach ($ipsArray as $nodetypeid => $newdata) {
                            if ($nodetypeid !== 'alive_ip' && is_array($newdata) && isset($newdata['aliveips'])) {
                                foreach ($newdata['aliveips'] as $ipNodeId) {
                                    $ip = explode('_', (string)$ipNodeId)[0];
                                    $ipmap[$ip] = 1;
                                }
                            }
                        }
                        $count = count($ipmap);
                    } else {
                        foreach ($ipsArray as $nodetypeid => $newdata) {
                            if ($nodetypeid !== 'alive_ip' && is_array($newdata) && isset($newdata['aliveips'])) {
                                $count += count($newdata['aliveips']);
                            }
                        }
                    }
                    $ipsArray['alive_ip'] = $count;
                    Cache::put($key, $ipsArray, self::TTL_SECONDS);
                });
            } catch (\Illuminate\Contracts\Cache\LockTimeoutException $e) {
                continue;
            }
        }
    }
}
