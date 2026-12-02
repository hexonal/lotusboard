<?php

$raw = env(
    'TRUSTED_PROXIES',
    '127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,::1'
);

if ($raw === false || $raw === null) {
    $proxies = null;
} else {
    $trimmed = trim((string)$raw);
    if ($trimmed === '' || strtolower($trimmed) === 'none') {
        $proxies = null;
    } elseif ($trimmed === '*' || $trimmed === '**') {
        $proxies = $trimmed;
    } else {
        $proxies = array_values(array_filter(array_map('trim', explode(',', $trimmed)), static function ($item) {
            return $item !== '';
        }));
        if (empty($proxies)) {
            $proxies = null;
        }
    }
}

return [

    /*
    |--------------------------------------------------------------------------
    | Trusted Proxies
    |--------------------------------------------------------------------------
    |
    | Comma-separated IP/CIDR list via TRUSTED_PROXIES, '*' to trust all
    | proxies, or 'none' to disable proxy trust. Defaults to private ranges
    | matching reverse-proxy / double-Caddy deployments.
    |
    */

    'proxies' => $proxies,

];
