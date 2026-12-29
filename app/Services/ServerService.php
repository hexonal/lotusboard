<?php

namespace App\Services;

use App\Models\ServerHysteria;
use App\Models\ServerLog;
use App\Models\ServerRoute;
use App\Models\ServerShadowsocks;
use App\Models\ServerVless;
use App\Models\ServerV2node;
use App\Models\User;
use App\Models\ServerVmess;
use App\Models\ServerTrojan;
use App\Models\ServerTuic;
use App\Models\ServerAnytls;
use App\Utils\CacheKey;
use App\Utils\Helper;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class ServerService
{
    public const SENSITIVE_TLS_KEYS = [
        'private_key',
        'ech_key',
        'mldsa65Seed',
        'mldsa65_seed',
    ];

    public const SENSITIVE_ENCRYPTION_KEYS = [
        'private_key',
    ];

    public const SERVER_CACHE_VERSION_KEY = 'SERVER_CONFIG_VERSION';

    public static function getCacheVersion(): string
    {
        $ver = Cache::get(self::SERVER_CACHE_VERSION_KEY);
        if (!is_string($ver) && !is_int($ver)) {
            $ver = '1';
            Cache::forever(self::SERVER_CACHE_VERSION_KEY, $ver);
        }
        return (string)$ver;
    }

    public static function invalidateServerCache(): void
    {
        try {
            $ver = bin2hex(random_bytes(6));
        } catch (\Throwable $e) {
            $ver = (string)microtime(true);
        }
        Cache::forever(self::SERVER_CACHE_VERSION_KEY, $ver);
    }

    public static function stripSensitiveSettings(array $server): array
    {
        if (isset($server['tls_settings']) && is_array($server['tls_settings'])) {
            $server['tls_settings'] = array_diff_key(
                $server['tls_settings'],
                array_flip(self::SENSITIVE_TLS_KEYS)
            );
        }
        if (isset($server['encryption_settings']) && is_array($server['encryption_settings'])) {
            $server['encryption_settings'] = array_diff_key(
                $server['encryption_settings'],
                array_flip(self::SENSITIVE_ENCRYPTION_KEYS)
            );
        }
        return $server;
    }

    public static function isPortHoppingServer(array $server): bool
    {
        $type = $server['type'] ?? '';
        if ($type === 'hysteria') {
            return (int)($server['version'] ?? 1) === 2;
        }
        if ($type === 'v2node') {
            return ($server['protocol'] ?? '') === 'hysteria2';
        }
        return false;
    }

    public static function normalizeServerPort(array $server): array
    {
        $rawPort = (string)($server['port'] ?? '');
        $hasRange = strpos($rawPort, '-') !== false || strpos($rawPort, ',') !== false;
        if ($hasRange) {
            if (self::isPortHoppingServer($server)) {
                $server['port'] = $rawPort;
                $server['mport'] = $rawPort;
            } else {
                $firstSegment = explode(',', $rawPort)[0];
                $server['port'] = strpos($firstSegment, '-') !== false
                    ? (int)Helper::randomPort($firstSegment)
                    : (int)$firstSegment;
            }
        } else {
            $server['port'] = (int)$rawPort;
        }
        return $server;
    }

    private function batchGetCache(array $keys): array
    {
        $unique = array_values(array_unique(array_filter($keys, static function ($k) {
            return is_string($k) && $k !== '';
        })));
        if (empty($unique)) {
            return [];
        }
        $result = Cache::many($unique);
        return is_array($result) ? $result : [];
    }

    private function loadVisibleWithParents(string $modelClass): array
    {
        $rows = $modelClass::where('show', 1)->orderBy('sort', 'ASC')->get()->keyBy('id');
        $missingParentIds = [];
        foreach ($rows as $v) {
            $pid = $v['parent_id'] ?? null;
            if ($pid && !isset($rows[$pid])) {
                $missingParentIds[] = (int)$pid;
            }
        }
        $parents = [];
        if (!empty($missingParentIds)) {
            $parentRows = $modelClass::whereIn('id', array_values(array_unique($missingParentIds)))
                ->get(['id', 'created_at']);
            foreach ($parentRows as $p) {
                $parents[$p['id']] = $p;
            }
        }
        return [$rows, $parents];
    }

    private function collectGroupServersRaw(int $groupId): array
    {
        $servers = [];

        // Shadowsocks
        [$rows, $parents] = $this->loadVisibleWithParents(ServerShadowsocks::class);
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($rows[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $item = $v->toArray();
            $item['type'] = 'shadowsocks';
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            if (($v['obfs'] ?? null) === 'http') {
                $item['obfs'] = 'http';
                $item['obfs-host'] = $v['obfs_settings']['host'] ?? '';
                $item['obfs-path'] = $v['obfs_settings']['path'] ?? '/';
            }
            $item['_check_key'] = CacheKey::get('SERVER_SHADOWSOCKS_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        // VMess
        $rows = ServerVmess::where('show', 1)->orderBy('sort', 'ASC')->get();
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $targetId = $v['parent_id'] ?: $v['id'];
            $item = $v->toArray();
            $item['type'] = 'vmess';
            $item['_check_key'] = CacheKey::get('SERVER_VMESS_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        // Trojan
        $rows = ServerTrojan::where('show', 1)->orderBy('sort', 'ASC')->get();
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $targetId = $v['parent_id'] ?: $v['id'];
            $item = $v->toArray();
            $item['type'] = 'trojan';
            $item['_check_key'] = CacheKey::get('SERVER_TROJAN_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        // TUIC
        [$rows, $parents] = $this->loadVisibleWithParents(ServerTuic::class);
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($rows[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $item = $v->toArray();
            $item['type'] = 'tuic';
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item['_check_key'] = CacheKey::get('SERVER_TUIC_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        // Hysteria
        [$rows, $parents] = $this->loadVisibleWithParents(ServerHysteria::class);
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($rows[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $item = $v->toArray();
            $item['type'] = 'hysteria';
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item['server_key'] = Helper::getServerKey($item['created_at'], 16);
            $item['_check_key'] = CacheKey::get('SERVER_HYSTERIA_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        // VLESS
        $rows = ServerVless::where('show', 1)->orderBy('sort', 'ASC')->get();
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $targetId = $v['parent_id'] ?: $v['id'];
            $item = $v->toArray();
            $item['type'] = 'vless';
            $item = self::stripSensitiveSettings($item);
            $item['_check_key'] = CacheKey::get('SERVER_VLESS_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        // AnyTLS
        [$rows, $parents] = $this->loadVisibleWithParents(ServerAnytls::class);
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($rows[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $item = $v->toArray();
            $item['type'] = 'anytls';
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item['_check_key'] = CacheKey::get('SERVER_ANYTLS_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        // v2node
        [$rows, $parents] = $this->loadVisibleWithParents(ServerV2node::class);
        foreach ($rows as $v) {
            if (!in_array($groupId, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($rows[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $item = $v->toArray();
            $item['type'] = 'v2node';
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item = self::stripSensitiveSettings($item);
            $item['_check_key'] = CacheKey::get('SERVER_V2NODE_LAST_CHECK_AT', $targetId);
            $servers[] = $item;
        }

        $tmp = array_column($servers, 'sort');
        array_multisort($tmp, SORT_ASC, $servers);
        return $servers;
    }

    public function getAvailableVless(User $user): array
    {
        $servers = [];
        $rows = ServerVless::where('show', 1)->orderBy('sort', 'ASC')->get();
        $cacheKeys = [];
        foreach ($rows as $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $targetId = $v['parent_id'] ?: $v['id'];
            $cacheKeys[$v['id']] = CacheKey::get('SERVER_VLESS_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($rows as $v) {
            if (!isset($cacheKeys[$v['id']])) continue;
            $item = $v->toArray();
            $item['type'] = 'vless';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$v['id']]] ?? null;
            $item = self::stripSensitiveSettings($item);
            $item = self::normalizeServerPort($item);
            $servers[] = $item;
        }

        return $servers;
    }

    public function getAvailableVmess(User $user): array
    {
        $servers = [];
        $rows = ServerVmess::where('show', 1)->orderBy('sort', 'ASC')->get();
        $cacheKeys = [];
        foreach ($rows as $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $targetId = $v['parent_id'] ?: $v['id'];
            $cacheKeys[$v['id']] = CacheKey::get('SERVER_VMESS_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($rows as $v) {
            if (!isset($cacheKeys[$v['id']])) continue;
            $item = $v->toArray();
            $item['type'] = 'vmess';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$v['id']]] ?? null;
            $item = self::normalizeServerPort($item);
            $servers[] = $item;
        }

        return $servers;
    }

    public function getAvailableTrojan(User $user): array
    {
        $servers = [];
        $rows = ServerTrojan::where('show', 1)->orderBy('sort', 'ASC')->get();
        $cacheKeys = [];
        foreach ($rows as $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $targetId = $v['parent_id'] ?: $v['id'];
            $cacheKeys[$v['id']] = CacheKey::get('SERVER_TROJAN_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($rows as $v) {
            if (!isset($cacheKeys[$v['id']])) continue;
            $item = $v->toArray();
            $item['type'] = 'trojan';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$v['id']]] ?? null;
            $item = self::normalizeServerPort($item);
            $servers[] = $item;
        }
        return $servers;
    }

    public function getAvailableTuic(User $user)
    {
        $availableServers = [];
        [$servers, $parents] = $this->loadVisibleWithParents(ServerTuic::class);
        $cacheKeys = [];
        foreach ($servers as $key => $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($servers[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $cacheKeys[$key] = CacheKey::get('SERVER_TUIC_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($servers as $key => $v) {
            if (!isset($cacheKeys[$key])) continue;
            $parent = !empty($v['parent_id']) ? ($servers[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $item = $v->toArray();
            $item['type'] = 'tuic';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$key]] ?? null;
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item = self::normalizeServerPort($item);
            $availableServers[] = $item;
        }
        return $availableServers;
    }

    public function getAvailableHysteria(User $user)
    {
        $availableServers = [];
        [$servers, $parents] = $this->loadVisibleWithParents(ServerHysteria::class);
        $cacheKeys = [];
        foreach ($servers as $key => $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($servers[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $cacheKeys[$key] = CacheKey::get('SERVER_HYSTERIA_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($servers as $key => $v) {
            if (!isset($cacheKeys[$key])) continue;
            $parent = !empty($v['parent_id']) ? ($servers[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $item = $v->toArray();
            $item['type'] = 'hysteria';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$key]] ?? null;
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item['server_key'] = Helper::getServerKey($item['created_at'], 16);
            $item = self::normalizeServerPort($item);
            $availableServers[] = $item;
        }
        return $availableServers;
    }

    public function getAvailableShadowsocks(User $user)
    {
        $servers = [];
        [$shadowsocks, $parents] = $this->loadVisibleWithParents(ServerShadowsocks::class);
        $cacheKeys = [];
        foreach ($shadowsocks as $key => $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($shadowsocks[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $cacheKeys[$key] = CacheKey::get('SERVER_SHADOWSOCKS_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($shadowsocks as $key => $v) {
            if (!isset($cacheKeys[$key])) continue;
            $parent = !empty($v['parent_id']) ? ($shadowsocks[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $item = $v->toArray();
            $item['type'] = 'shadowsocks';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$key]] ?? null;
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            if (($v['obfs'] ?? null) === 'http') {
                $item['obfs'] = 'http';
                $item['obfs-host'] = $v['obfs_settings']['host'] ?? '';
                $item['obfs-path'] = $v['obfs_settings']['path'] ?? '/';
            }
            $item = self::normalizeServerPort($item);
            $servers[] = $item;
        }
        return $servers;
    }

    public function getAvailableAnyTLS(User $user)
    {
        $servers = [];
        [$anytls, $parents] = $this->loadVisibleWithParents(ServerAnytls::class);
        $cacheKeys = [];
        foreach ($anytls as $key => $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($anytls[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $cacheKeys[$key] = CacheKey::get('SERVER_ANYTLS_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($anytls as $key => $v) {
            if (!isset($cacheKeys[$key])) continue;
            $parent = !empty($v['parent_id']) ? ($anytls[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $item = $v->toArray();
            $item['type'] = 'anytls';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$key]] ?? null;
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item = self::normalizeServerPort($item);
            $servers[] = $item;
        }
        return $servers;
    }

    public function getAvailableV2node(User $user)
    {
        $servers = [];
        [$v2node, $parents] = $this->loadVisibleWithParents(ServerV2node::class);
        $cacheKeys = [];
        foreach ($v2node as $key => $v) {
            if (!in_array($user->group_id, (array)$v['group_id'])) continue;
            $parent = !empty($v['parent_id']) ? ($v2node[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $targetId = $parent ? $v['parent_id'] : $v['id'];
            $cacheKeys[$key] = CacheKey::get('SERVER_V2NODE_LAST_CHECK_AT', $targetId);
        }
        $cachedChecks = $this->batchGetCache(array_values($cacheKeys));
        foreach ($v2node as $key => $v) {
            if (!isset($cacheKeys[$key])) continue;
            $parent = !empty($v['parent_id']) ? ($v2node[$v['parent_id']] ?? ($parents[$v['parent_id']] ?? null)) : null;
            $item = $v->toArray();
            $item['type'] = 'v2node';
            $item['last_check_at'] = $cachedChecks[$cacheKeys[$key]] ?? null;
            if ($parent) {
                $item['created_at'] = $parent['created_at'];
            }
            $item = self::stripSensitiveSettings($item);
            $item = self::normalizeServerPort($item);
            $servers[] = $item;
        }
        return $servers;
    }

    public function getAvailableServers(User $user)
    {
        if ($user->group_id === null || $user->group_id === '') {
            return [];
        }
        $groupId = (int)$user->group_id;
        $ttl = (int)config('v2board.server_available_cache_ttl', 30);
        if ($ttl > 0) {
            $cacheKey = 'SERVER_AVAILABLE_V' . self::getCacheVersion() . '_G' . $groupId;
            $servers = Cache::remember($cacheKey, $ttl, function () use ($groupId) {
                return $this->collectGroupServersRaw($groupId);
            });
        } else {
            $servers = $this->collectGroupServersRaw($groupId);
        }

        if (empty($servers)) {
            return [];
        }

        // Single batched Cache::many across all 8 protocol types
        $checkKeys = [];
        foreach ($servers as $s) {
            if (!empty($s['_check_key'])) {
                $checkKeys[] = $s['_check_key'];
            }
        }
        $cachedChecks = $this->batchGetCache($checkKeys);
        $now = time();

        return array_map(function ($server) use ($cachedChecks, $now) {
            $checkKey = $server['_check_key'] ?? '';
            unset($server['_check_key']);
            $server['last_check_at'] = $checkKey !== '' ? ($cachedChecks[$checkKey] ?? null) : null;
            $server = self::normalizeServerPort($server);
            $server['is_online'] = ($now - 300 > (int)($server['last_check_at'] ?? 0)) ? 0 : 1;
            $server['cache_key'] = "{$server['type']}-{$server['id']}-{$server['updated_at']}-{$server['is_online']}";
            return $server;
        }, $servers);
    }

    public function getAvailableUsers($groupId)
    {
        return User::whereIn('group_id', $groupId)
            ->whereRaw('u + d < transfer_enable')
            ->where(function ($query) {
                $query->where('expired_at', '>=', time())
                    ->orWhere('expired_at', NULL);
            })
            ->where('banned', 0)
            ->select([
                'id',
                'uuid',
                'speed_limit',
                'device_limit'
            ])
            ->get();
    }

    /**
     * Lightweight query for high-frequency node user pulls (avoids Eloquent hydration overhead).
     */
    public function getAvailableUsersForNode($groupId): array
    {
        $groupIds = array_values(array_unique(array_map('intval', (array)$groupId)));
        if (empty($groupIds)) {
            return [];
        }
        $rows = DB::table('v2_user')
            ->whereIn('group_id', $groupIds)
            ->whereRaw('u + d < transfer_enable')
            ->where(function ($query) {
                $query->where('expired_at', '>=', time())
                    ->orWhereNull('expired_at');
            })
            ->where('banned', 0)
            ->select(['id', 'uuid', 'speed_limit', 'device_limit'])
            ->get();

        $users = [];
        foreach ($rows as $row) {
            $entry = [
                'id' => (int)$row->id,
                'uuid' => (string)$row->uuid,
            ];
            if ($row->speed_limit !== null) {
                $entry['speed_limit'] = (int)$row->speed_limit;
            }
            if ($row->device_limit !== null) {
                $entry['device_limit'] = (int)$row->device_limit;
            }
            $users[] = $entry;
        }
        return $users;
    }

    public function log(int $userId, int $serverId, int $u, int $d, float $rate, string $method)
    {
        if (($u + $d) < 10240) return true;
        $timestamp = strtotime(date('Y-m-d'));
        $serverLog = ServerLog::where('log_at', '>=', $timestamp)
            ->where('log_at', '<', $timestamp + 3600)
            ->where('server_id', $serverId)
            ->where('user_id', $userId)
            ->where('rate', $rate)
            ->where('method', $method)
            ->first();
        if ($serverLog) {
            try {
                $serverLog->increment('u', $u);
                $serverLog->increment('d', $d);
                return true;
            } catch (\Exception $e) {
                return false;
            }
        } else {
            $serverLog = new ServerLog();
            $serverLog->user_id = $userId;
            $serverLog->server_id = $serverId;
            $serverLog->u = $u;
            $serverLog->d = $d;
            $serverLog->rate = $rate;
            $serverLog->log_at = $timestamp;
            $serverLog->method = $method;
            return $serverLog->save();
        }
    }

    public function getAllShadowsocks()
    {
        $servers = ServerShadowsocks::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'shadowsocks';
        }
        return $servers;
    }

    public function getAllVMess()
    {
        $servers = ServerVmess::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'vmess';
        }
        return $servers;
    }

    public function getAllVLess()
    {
        $servers = ServerVless::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'vless';
        }
        return $servers;
    }

    public function getAllTrojan()
    {
        $servers = ServerTrojan::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'trojan';
        }
        return $servers;
    }

    public function getAllTuic()
    {
        $servers = ServerTuic::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'tuic';
        }
        return $servers;
    }

    public function getAllHysteria()
    {
        $servers = ServerHysteria::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'hysteria';
        }
        return $servers;
    }

    public function getAllAnyTLS()
    {
        $servers = ServerAnytls::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'anytls';
            if (isset($v['padding_scheme'])) {
                $servers[$k]['padding_scheme'] = json_encode($v['padding_scheme']);
            }
        }
        return $servers;
    }

    public function getAllV2node()
    {
        $servers = ServerV2node::orderBy('sort', 'ASC')
            ->get()
            ->toArray();
        foreach ($servers as $k => $v) {
            $servers[$k]['type'] = 'v2node';
            if (isset($v['padding_scheme'])) {
                $servers[$k]['padding_scheme'] = json_encode($v['padding_scheme']);
            }

            $apiHost = config('v2board.server_api_url', config('v2board.app_url'));
            $apiKey = config('v2board.server_token', '');
            $nodeId = (int) $v['id'];
            $apiHostArg = escapeshellarg((string) $apiHost);
            $apiKeyArg = escapeshellarg((string) $apiKey);
            $servers[$k]['install_command'] = sprintf(
                'wget -N https://raw.githubusercontent.com/hexonal/v2node/main/script/install.sh && bash install.sh --api-host %s --node-id %d --api-key %s',
                $apiHostArg,
                $nodeId,
                $apiKeyArg
            );
        }
        return $servers;
    }

    private function mergeData(&$servers)
    {
        $keys = [];
        $keyMap = [];
        foreach ($servers as $k => $v) {
            $serverType = strtoupper($v['type']);
            $targetId = $v['parent_id'] ?? $v['id'];
            $onlineKey = CacheKey::get("SERVER_{$serverType}_ONLINE_USER", $targetId);
            $checkKey = CacheKey::get("SERVER_{$serverType}_LAST_CHECK_AT", $targetId);
            $pushKey = CacheKey::get("SERVER_{$serverType}_LAST_PUSH_AT", $targetId);
            $keyMap[$k] = [$onlineKey, $checkKey, $pushKey];
            $keys[] = $onlineKey;
            $keys[] = $checkKey;
            $keys[] = $pushKey;
        }
        $cached = $this->batchGetCache($keys);
        $now = time();
        foreach ($servers as $k => $v) {
            [$onlineKey, $checkKey, $pushKey] = $keyMap[$k];
            $servers[$k]['online'] = $cached[$onlineKey] ?? null;
            $servers[$k]['last_check_at'] = $cached[$checkKey] ?? null;
            $servers[$k]['last_push_at'] = $cached[$pushKey] ?? null;
            $lastCheckAt = (int)($servers[$k]['last_check_at'] ?? 0);
            $lastPushAt = (int)($servers[$k]['last_push_at'] ?? 0);
            if (($now - 300) >= $lastCheckAt) {
                $servers[$k]['available_status'] = 0;
            } else if (($now - 300) >= $lastPushAt) {
                $servers[$k]['available_status'] = 1;
            } else {
                $servers[$k]['available_status'] = 2;
            }
        }
    }

    public function getAllServers()
    {
        $servers = array_merge(
            $this->getAllShadowsocks(),
            $this->getAllVMess(),
            $this->getAllTrojan(),
            $this->getAllTuic(),
            $this->getAllHysteria(),
            $this->getAllVLess(),
            $this->getAllAnyTLS(),
            $this->getAllV2node()
        );
        $this->mergeData($servers);
        $tmp = array_column($servers, 'sort');
        array_multisort($tmp, SORT_ASC, $servers);
        return $servers;
    }

    public function getRoutes(array $routeIds)
    {
        $routeIds = array_map('intval', $routeIds);
        if (empty($routeIds)) {
            return collect([]);
        }
        $ttl = (int)config('v2board.server_node_cache_ttl', 300);
        $loadRoutes = static function () use ($routeIds) {
            $order = implode(',', $routeIds);
            $routes = ServerRoute::select(['id', 'match', 'action', 'action_value'])
                ->whereIn('id', $routeIds)
                ->orderByRaw("FIELD(id, $order)")
                ->get();
            foreach ($routes as $k => $route) {
                $array = json_decode($route->match, true);
                if (is_array($array)) $routes[$k]['match'] = $array;
            }
            return $routes;
        };
        if ($ttl <= 0) {
            return $loadRoutes();
        }
        $cacheKey = 'SERVER_ROUTES_V' . self::getCacheVersion() . '_' . implode('_', $routeIds);
        return Cache::remember($cacheKey, $ttl, $loadRoutes);
    }

    public function getServer($serverId, $serverType)
    {
        $modelMap = [
            'v2node' => ServerV2node::class,
            'vmess' => ServerVmess::class,
            'shadowsocks' => ServerShadowsocks::class,
            'trojan' => ServerTrojan::class,
            'tuic' => ServerTuic::class,
            'hysteria' => ServerHysteria::class,
            'vless' => ServerVless::class,
            'anytls' => ServerAnytls::class,
        ];
        if (!isset($modelMap[$serverType])) {
            return false;
        }
        $modelClass = $modelMap[$serverType];
        // All Server* models use InvalidatesServerCache to bump SERVER_CONFIG_VERSION on save/delete,
        // so a 300s default TTL safely avoids remote MySQL round-trips without stale node configs.
        $ttl = (int)config('v2board.server_node_cache_ttl', 300);
        if ($ttl <= 0) {
            return $modelClass::find($serverId);
        }
        $cacheKey = 'SERVER_NODE_V' . self::getCacheVersion() . '_' . $serverType . '_' . (string)$serverId;
        $cached = Cache::get($cacheKey);
        if ($cached !== null) {
            return $cached;
        }
        $node = $modelClass::find($serverId);
        if ($node) {
            Cache::put($cacheKey, $node, $ttl);
        }
        return $node;
    }
}
