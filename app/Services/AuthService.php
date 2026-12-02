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

    public function generateAuthData(Request $request)
    {
        $guid = Helper::guid();
        $now = time();
        $ttl = max(60, (int)config('v2board.jwt_ttl', self::DEFAULT_JWT_TTL));
        $authData = JWT::encode([
            'id' => $this->user->id,
            'session' => $guid,
            'iat' => $now,
            'exp' => $now + $ttl,
        ], config('app.key'), 'HS256');
        self::addSession($this->user->id, $guid, [
            'ip' => $request->ip(),
            'login_at' => $now,
            'ua' => $request->userAgent(),
            'auth_data' => $authData
        ]);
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
        return array_key_exists($session, $sessions);
    }

    private static function addSession($userId, $guid, $meta)
    {
        $cacheKey = CacheKey::get("USER_SESSIONS", $userId);
        $sessions = (array)(Cache::get($cacheKey, []) ?? []);
        $sessions[$guid] = $meta;
        if (!Cache::put(
            $cacheKey,
            $sessions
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
        if (!Cache::put(
            $cacheKey,
            $sessions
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
