<?php

namespace App\Services;

use App\Utils\CacheKey;
use App\Utils\Helper;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Http\Request;

class AuthService
{
    private $user;

    public function __construct(User $user)
    {
        $this->user = $user;
    }

    public const DEFAULT_JWT_TTL = 2592000; // 30 days
    public const MAX_SESSIONS_PER_USER = 20;

    public static function sessionTtl(): int
    {
        return max(60, (int)config('v2board.jwt_ttl', self::DEFAULT_JWT_TTL));
    }

    public static function maxSessions(): int
    {
        return max(1, (int)config('v2board.max_sessions_per_user', self::MAX_SESSIONS_PER_USER));
    }

    public function generateAuthData(Request $request)
    {
        $guid = Helper::guid();
        $now = time();
        $ttl = self::sessionTtl();
        $authData = JWT::encode([
            'id' => $this->user->id,
            'session' => $guid,
            'iat' => $now,
            'exp' => $now + $ttl,
        ], config('app.key'), 'HS256');
        self::addSession($this->user->id, $guid, [
            'ip' => $request->ip(),
            'login_at' => $now,
            'expires_at' => $now + $ttl,
            'ua' => $request->userAgent(),
            'auth_data' => $authData
        ], $ttl);
        return [
            'token' => $this->user->token,
            'is_admin' => $this->user->is_admin,
            'auth_data' => $authData
        ];
    }

    public static function decryptAuthData($jwt)
    {
        if (!is_string($jwt) || $jwt === '') {
            return false;
        }
        try {
            $cached = Cache::get($jwt);
            if (is_array($cached)) {
                if (!empty($cached['banned'])) {
                    Cache::forget($jwt);
                    return false;
                }
                return $cached;
            }

            $data = (array)JWT::decode($jwt, new Key(config('app.key'), 'HS256'));
            if (!isset($data['id'], $data['session'])) {
                return false;
            }
            if (!self::checkSession($data['id'], $data['session'])) {
                return false;
            }
            $user = User::select([
                'id',
                'email',
                'is_admin',
                'is_staff',
                'banned'
            ])->find($data['id']);
            if (!$user || !empty($user->banned)) {
                return false;
            }

            $cacheTtl = 3600;
            if (isset($data['exp']) && is_numeric($data['exp'])) {
                $remaining = (int)$data['exp'] - time();
                if ($remaining <= 0) {
                    return false;
                }
                $cacheTtl = min($cacheTtl, $remaining);
            }

            $userData = $user->toArray();
            Cache::put($jwt, $userData, $cacheTtl);
            return $userData;
        } catch (\Throwable $e) {
            return false;
        }
    }

    private static function checkSession($userId, $session)
    {
        $sessions = (array)(Cache::get(CacheKey::get("USER_SESSIONS", $userId)) ?? []);
        if (!array_key_exists($session, $sessions)) {
            return false;
        }
        $meta = $sessions[$session];
        if (is_array($meta) && isset($meta['expires_at']) && is_numeric($meta['expires_at'])) {
            if ((int)$meta['expires_at'] <= time()) {
                return false;
            }
        }
        return true;
    }

    private static function addSession($userId, $guid, $meta, ?int $ttl = null)
    {
        $ttl = $ttl ?? self::sessionTtl();
        $now = time();
        $cacheKey = CacheKey::get("USER_SESSIONS", $userId);
        $sessions = (array)(Cache::get($cacheKey, []) ?? []);

        // Prune expired sessions and forget their cached JWTs.
        foreach ($sessions as $existingId => $existingMeta) {
            $expiresAt = is_array($existingMeta)
                ? (int)($existingMeta['expires_at'] ?? ((int)($existingMeta['login_at'] ?? 0) + $ttl))
                : 0;
            if ($expiresAt <= $now) {
                if (is_array($existingMeta) && isset($existingMeta['auth_data']) && is_string($existingMeta['auth_data'])) {
                    Cache::forget($existingMeta['auth_data']);
                }
                unset($sessions[$existingId]);
            }
        }

        if (!isset($meta['expires_at'])) {
            $meta['expires_at'] = $now + $ttl;
        }
        $sessions[$guid] = $meta;

        // Enforce per-user session cap by evicting the oldest sessions first.
        $maxSessions = self::maxSessions();
        if (count($sessions) > $maxSessions) {
            uasort($sessions, static function ($a, $b) {
                $aTime = is_array($a) ? (int)($a['login_at'] ?? 0) : 0;
                $bTime = is_array($b) ? (int)($b['login_at'] ?? 0) : 0;
                return $aTime <=> $bTime;
            });
            $overflow = count($sessions) - $maxSessions;
            foreach (array_slice(array_keys($sessions), 0, $overflow) as $evictId) {
                $evicted = $sessions[$evictId] ?? null;
                if (is_array($evicted) && isset($evicted['auth_data']) && is_string($evicted['auth_data'])) {
                    Cache::forget($evicted['auth_data']);
                }
                unset($sessions[$evictId]);
            }
        }

        if (!Cache::put(
            $cacheKey,
            $sessions,
            $ttl
        )) return false;
        return true;
    }

    public function getSessions()
    {
        return (array)(Cache::get(CacheKey::get("USER_SESSIONS", $this->user->id), []) ?? []);
    }

    public function removeSession($sessionId)
    {
        $cacheKey = CacheKey::get("USER_SESSIONS", $this->user->id);
        $sessions = (array)(Cache::get($cacheKey, []) ?? []);
        if (isset($sessions[$sessionId]['auth_data']) && is_string($sessions[$sessionId]['auth_data'])) {
            Cache::forget($sessions[$sessionId]['auth_data']);
        }
        unset($sessions[$sessionId]);
        if (empty($sessions)) {
            return Cache::forget($cacheKey);
        }
        if (!Cache::put(
            $cacheKey,
            $sessions,
            self::sessionTtl()
        )) return false;
        return true;
    }

    public function removeAllSession()
    {
        $cacheKey = CacheKey::get("USER_SESSIONS", $this->user->id);
        $sessions = (array)(Cache::get($cacheKey, []) ?? []);
        foreach ($sessions as $guid => $meta) {
            if (isset($meta['auth_data']) && is_string($meta['auth_data'])) {
                Cache::forget($meta['auth_data']);
            }
        }
        return Cache::forget($cacheKey);
    }
}
