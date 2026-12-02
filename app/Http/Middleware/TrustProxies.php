<?php

namespace App\Http\Middleware;

use Fideloper\Proxy\TrustProxies as Middleware;
use Illuminate\Http\Request;

class TrustProxies extends Middleware
{
    public const DEFAULT_PRIVATE_RANGES = [
        '127.0.0.1',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        'fc00::/7',
        '::1',
    ];

    /**
     * The trusted proxies for this application.
     *
     * @var array|string|null
     */
    protected $proxies;

    /**
     * The headers that should be used to detect proxies.
     *
     * @var int
     */
    protected $headers =
        Request::HEADER_X_FORWARDED_FOR |
        Request::HEADER_X_FORWARDED_HOST |
        Request::HEADER_X_FORWARDED_PORT |
        Request::HEADER_X_FORWARDED_PROTO;

    /**
     * Resolve trusted proxies from config/trustedproxy.php (backed by TRUSTED_PROXIES env),
     * defaulting to RFC1918/loopback/ULA private ranges for reverse-proxy deployments.
     *
     * @return array|string|null
     */
    protected function proxies()
    {
        if ($this->proxies !== null) {
            return $this->proxies;
        }

        $configured = config('trustedproxy.proxies');
        if ($configured === null) {
            return self::DEFAULT_PRIVATE_RANGES;
        }

        return self::parseProxies($configured);
    }

    /**
     * @param array|string|false|null $value
     * @return array|string|null
     */
    public static function parseProxies($value)
    {
        if ($value === false || $value === '' || $value === 'none') {
            return null;
        }
        if ($value === '*' || $value === '**') {
            return $value;
        }
        if (is_array($value)) {
            $filtered = array_values(array_filter(array_map('trim', $value), function ($item) {
                return $item !== '';
            }));
            return empty($filtered) ? null : $filtered;
        }
        if (is_string($value)) {
            $parts = array_values(array_filter(array_map('trim', explode(',', $value)), function ($item) {
                return $item !== '';
            }));
            return empty($parts) ? null : $parts;
        }
        return null;
    }
}
