<?php

namespace App\Http\Middleware;

use Closure;

class CORS
{
    public function handle($request, Closure $next)
    {
        $origin = self::normalizeOrigin((string)$request->header('origin', ''));
        $response = $next($request);

        if ($origin !== '') {
            $response->header('Vary', 'Origin');
            if ($this->isAllowedOrigin($origin, $request)) {
                $response->header('Access-Control-Allow-Origin', $origin);
                $response->header('Access-Control-Allow-Methods', 'GET,POST,OPTIONS,HEAD');
                $response->header('Access-Control-Allow-Headers', 'Origin,Content-Type,Accept,Authorization,X-Request-With');
                $response->header('Access-Control-Allow-Credentials', 'true');
                $response->header('Access-Control-Max-Age', 10080);
            }
        }

        return $response;
    }

    private function isAllowedOrigin(string $origin, $request): bool
    {
        $sameOrigin = self::normalizeOrigin($request->getSchemeAndHttpHost());
        if ($sameOrigin !== '' && strcasecmp($origin, $sameOrigin) === 0) {
            return true;
        }

        foreach ($this->allowedOrigins() as $allowed) {
            if (strcasecmp($origin, $allowed) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Collect explicit trusted origins. Never accepts '*' with credentials.
     *
     * @return string[]
     */
    private function allowedOrigins(): array
    {
        $candidates = [];

        $configured = config('cors.allowed_origins', []);
        if (is_array($configured)) {
            $candidates = array_merge($candidates, $configured);
        }

        foreach (['v2board.app_url', 'app.url'] as $key) {
            $url = config($key);
            if (is_string($url) && $url !== '') {
                $candidates[] = $url;
            }
        }

        $subscribeUrls = config('v2board.subscribe_url');
        if (is_string($subscribeUrls) && $subscribeUrls !== '') {
            foreach (explode(',', $subscribeUrls) as $url) {
                $candidates[] = $url;
            }
        }

        $origins = [];
        foreach ($candidates as $candidate) {
            if (!is_string($candidate)) {
                continue;
            }
            $candidate = trim($candidate);
            if ($candidate === '' || $candidate === '*') {
                continue;
            }
            $normalized = self::normalizeOrigin($candidate);
            if ($normalized !== '') {
                $origins[$normalized] = $normalized;
            }
        }

        return array_values($origins);
    }

    public static function normalizeOrigin(string $url): string
    {
        $url = trim($url);
        if ($url === '') {
            return '';
        }
        $parts = parse_url($url);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            return '';
        }
        $scheme = strtolower($parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            return '';
        }
        $host = strtolower($parts['host']);
        $origin = "{$scheme}://{$host}";
        if (isset($parts['port'])) {
            $port = (int)$parts['port'];
            if (($scheme === 'http' && $port !== 80) || ($scheme === 'https' && $port !== 443)) {
                $origin .= ":{$port}";
            }
        }
        return $origin;
    }
}
