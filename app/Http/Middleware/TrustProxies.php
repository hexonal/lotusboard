<?php

namespace App\Http\Middleware;

use Closure;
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
     * Apply configured trusted proxies and honor CF-Connecting-IP only when the
     * immediate peer is a trusted proxy (never letting direct untrusted clients spoof IP).
     *
     * @param \Illuminate\Http\Request $request
     * @param \Closure $next
     * @return mixed
     */
    public function handle(Request $request, Closure $next)
    {
        $request::setTrustedProxies([], $this->getTrustedHeaderNames());
        $this->setTrustedProxyIpAddresses($request);

        if ($request->isFromTrustedProxy()) {
            $cfIp = trim((string)$request->headers->get('CF-Connecting-IP', ''));
            if ($cfIp !== '' && filter_var($cfIp, FILTER_VALIDATE_IP) !== false) {
                $currentIp = (string)$request->ip();
                $hasPublicForwardedIp = $request->headers->has('X-Forwarded-For')
                    && filter_var(
                        $currentIp,
                        FILTER_VALIDATE_IP,
                        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
                    ) !== false;
                if (!$hasPublicForwardedIp) {
                    $request->headers->set('X-Forwarded-For', $cfIp);
                }
            }
        }

        return $next($request);
    }

    /**
     * Override parent so fideloper/proxy honors proxies() default private ranges
     * when config/trustedproxy.php is not explicitly populated.
     *
     * @param \Illuminate\Http\Request $request
     */
    protected function setTrustedProxyIpAddresses(Request $request)
    {
        $trustedIps = $this->proxies();
        if ($trustedIps === null) {
            return;
        }
        if ($trustedIps === '*' || $trustedIps === '**') {
            $request->setTrustedProxies([$request->server->get('REMOTE_ADDR')], $this->getTrustedHeaderNames());
            return;
        }
        if (is_array($trustedIps)) {
            $request->setTrustedProxies($trustedIps, $this->getTrustedHeaderNames());
        }
    }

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

        $configured = $this->config ? $this->config->get('trustedproxy.proxies') : config('trustedproxy.proxies');
        if ($configured === null) {
            $hasExplicitKey = $this->config
                ? $this->config->has('trustedproxy.proxies')
                : false;
            return $hasExplicitKey ? null : self::DEFAULT_PRIVATE_RANGES;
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
