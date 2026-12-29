<?php

namespace App\Protocols\Support;

use App\Utils\Helper;

class ServerNormalizer
{
    /**
     * Unwrap v2node and normalize camelCase / snake_case settings arrays.
     */
    public static function normalize(array $server): array
    {
        if (($server['type'] ?? null) === 'v2node' && !empty($server['protocol'])) {
            $server['_raw_type'] = 'v2node';
            $server['type'] = $server['protocol'];
        }

        $tlsSnake = is_array($server['tls_settings'] ?? null) ? $server['tls_settings'] : [];
        $tlsCamel = is_array($server['tlsSettings'] ?? null) ? $server['tlsSettings'] : [];
        $tlsMerged = self::mergeTlsSettings($tlsCamel, $tlsSnake);
        if (!empty($tlsMerged)) {
            $server['tls_settings'] = $tlsMerged;
        } else {
            $server['tls_settings'] = $tlsSnake;
        }

        $netSnake = is_array($server['network_settings'] ?? null) ? $server['network_settings'] : [];
        $netCamel = is_array($server['networkSettings'] ?? null) ? $server['networkSettings'] : [];
        if (!empty($netCamel) || !empty($netSnake)) {
            $server['network_settings'] = array_replace_recursive($netCamel, $netSnake);
        } else {
            $server['network_settings'] = [];
        }

        return $server;
    }

    private static function mergeTlsSettings(array $camel, array $snake): array
    {
        $map = [
            'serverName' => 'server_name',
            'allowInsecure' => 'allow_insecure',
            'publicKey' => 'public_key',
            'shortId' => 'short_id',
            'spiderX' => 'spider_x',
            'echConfig' => 'ech_config',
            'echServerName' => 'ech_server_name',
            'mldsa65_verify' => 'mldsa65Verify',
        ];
        $normalized = [];
        foreach ($camel as $k => $v) {
            $target = $map[$k] ?? $k;
            $normalized[$target] = $v;
        }
        foreach ($snake as $k => $v) {
            $target = $map[$k] ?? $k;
            $normalized[$target] = $v;
        }
        return $normalized;
    }

    public static function tlsSettings(array $server): array
    {
        $norm = self::normalize($server);
        return $norm['tls_settings'];
    }

    public static function networkSettings(array $server): array
    {
        $norm = self::normalize($server);
        return $norm['network_settings'];
    }

    public static function tlsMode(array $server): int
    {
        $type = $server['type'] ?? '';
        if (array_key_exists('tls', $server) && $server['tls'] !== null && $server['tls'] !== '') {
            return (int)$server['tls'];
        }
        if (in_array($type, ['trojan', 'tuic', 'hysteria', 'hysteria2', 'anytls'], true)) {
            return 1;
        }
        return 0;
    }

    public static function isReality(array $server): bool
    {
        return self::tlsMode($server) === 2;
    }

    public static function isXmc(array $server): bool
    {
        return ($server['finalmask_tcp'] ?? null) === 'xmc';
    }

    public static function serverName(array $server): string
    {
        $ts = self::tlsSettings($server);
        foreach ([$server['server_name'] ?? null, $ts['server_name'] ?? null, $ts['serverName'] ?? null] as $v) {
            if (is_string($v) && trim($v) !== '') {
                return trim($v);
            }
        }
        return '';
    }

    public static function allowInsecure(array $server): bool
    {
        $ts = self::tlsSettings($server);
        $raw = $server['insecure']
            ?? $server['allow_insecure']
            ?? $ts['allow_insecure']
            ?? $ts['allowInsecure']
            ?? 0;
        return filter_var($raw, FILTER_VALIDATE_BOOLEAN) || (int)$raw === 1;
    }

    public static function fingerprint(array $server, string $default = 'chrome'): string
    {
        $ts = self::tlsSettings($server);
        $fp = $ts['fingerprint'] ?? '';
        return (is_string($fp) && trim($fp) !== '') ? trim($fp) : $default;
    }

    public static function publicKey(array $server): string
    {
        $ts = self::tlsSettings($server);
        return trim((string)($ts['public_key'] ?? $ts['publicKey'] ?? ''));
    }

    public static function shortId(array $server): string
    {
        $ts = self::tlsSettings($server);
        return trim((string)($ts['short_id'] ?? $ts['shortId'] ?? ''));
    }

    public static function spiderX(array $server): string
    {
        $ts = self::tlsSettings($server);
        return trim((string)($ts['spider_x'] ?? $ts['spiderX'] ?? $ts['spx'] ?? ''));
    }

    public static function mldsa65Verify(array $server): string
    {
        $ts = self::tlsSettings($server);
        return trim((string)($ts['mldsa65Verify'] ?? $ts['mldsa65_verify'] ?? $ts['pqv'] ?? ''));
    }

    public static function hasMldsa65Verify(array $server): bool
    {
        return self::mldsa65Verify($server) !== '';
    }

    public static function vlessEncryptionString(array $server): ?string
    {
        $encryption = trim((string)($server['encryption'] ?? ''));
        if ($encryption === '' || $encryption === 'none') {
            return null;
        }
        $encSettings = is_array($server['encryption_settings'] ?? null) ? $server['encryption_settings'] : [];
        if (empty($encSettings['password'])) {
            return null;
        }
        $mode = !empty($encSettings['mode']) ? (string)$encSettings['mode'] : 'native';
        $rtt = !empty($encSettings['rtt']) ? (string)$encSettings['rtt'] : '1rtt';
        $parts = [$encryption, $mode, $rtt];
        if (!empty($encSettings['client_padding'])) {
            $parts[] = (string)$encSettings['client_padding'];
        }
        $parts[] = (string)$encSettings['password'];
        return implode('.', $parts);
    }

    public static function hasVlessEncryption(array $server): bool
    {
        $encryption = trim((string)($server['encryption'] ?? ''));
        return $encryption !== '' && $encryption !== 'none';
    }

    public static function ss2022Password(string $password, array $server): string
    {
        $cipher = (string)($server['cipher'] ?? '');
        if (strpos($cipher, '2022-blake3-') === 0) {
            $length = $cipher === '2022-blake3-aes-128-gcm' ? 16 : 32;
            $serverKey = Helper::getServerKey($server['created_at'] ?? 0, $length);
            $userKey = Helper::uuidToBase64($password, $length);
            return "{$serverKey}:{$userKey}";
        }
        return $password;
    }

    /**
     * Unify legacy ServerShadowsocks obfs=http and v2node network=http settings.
     *
     * @return array{host:string,path:string}|null
     */
    public static function ssHttpObfs(array $server): ?array
    {
        if (($server['obfs'] ?? null) === 'http') {
            $settings = is_array($server['obfs_settings'] ?? null) ? $server['obfs_settings'] : [];
            $host = (string)($server['obfs-host'] ?? $server['obfs_host'] ?? $settings['host'] ?? '');
            $path = (string)($server['obfs-path'] ?? $server['obfs_path'] ?? $settings['path'] ?? '/');
            return ['host' => $host, 'path' => $path !== '' ? $path : '/'];
        }
        $ns = self::networkSettings($server);
        if (($server['network'] ?? null) === 'http') {
            $host = (string)($ns['Host'] ?? ($ns['headers']['Host'] ?? ($ns['host'] ?? '')));
            if ($host !== '' || !empty($ns['path'])) {
                $path = (string)($ns['path'] ?? '/');
                return ['host' => $host, 'path' => $path !== '' ? $path : '/'];
            }
        }
        return null;
    }

    public static function echMode(array $server): ?string
    {
        if (self::isReality($server)) {
            return null;
        }
        $ts = self::tlsSettings($server);
        $ech = $ts['ech'] ?? '';
        if ($ech === 'cloudflare') {
            return 'cloudflare';
        }
        if ($ech === 'custom' && self::echConfigBase64($server) !== null) {
            return 'custom';
        }
        return null;
    }

    /**
     * Extract clean single-string raw Base64 ECHConfigList (stripping PEM headers/whitespace if present).
     */
    public static function echConfigBase64(array $server): ?string
    {
        $ts = self::tlsSettings($server);
        $raw = $ts['ech_config'] ?? null;
        if (is_array($raw)) {
            $lines = [];
            foreach ($raw as $line) {
                $line = trim((string)$line);
                if ($line === '' || strpos($line, '-----BEGIN') === 0 || strpos($line, '-----END') === 0) {
                    continue;
                }
                $lines[] = $line;
            }
            $b64 = implode('', $lines);
        } elseif (is_string($raw)) {
            $cleaned = preg_replace('/-----BEGIN[^-]+-----|-----END[^-]+-----|\s+/', '', $raw);
            $b64 = is_string($cleaned) ? $cleaned : '';
        } else {
            return null;
        }
        return $b64 !== '' ? $b64 : null;
    }

    /**
     * Format custom ECH config as PEM line array required by sing-box tls.ech.config.
     *
     * @return string[]|null
     */
    public static function echConfigPemLines(array $server): ?array
    {
        $b64 = self::echConfigBase64($server);
        if ($b64 === null) {
            return null;
        }
        return [
            '-----BEGIN ECH CONFIGS-----',
            $b64,
            '-----END ECH CONFIGS-----',
        ];
    }

    public static function firstPort(array $server): int
    {
        $raw = (string)($server['port'] ?? '0');
        $parts = explode(',', $raw);
        $first = trim($parts[0]);
        if (strpos($first, '-') !== false) {
            $range = explode('-', $first, 2);
            return (int)trim($range[0]);
        }
        return (int)$first;
    }

    public static function portHoppingRange(array $server): ?string
    {
        $candidate = (string)($server['mport'] ?? $server['port'] ?? '');
        $candidate = trim($candidate);
        if ($candidate !== '' && (strpos($candidate, '-') !== false || strpos($candidate, ',') !== false)) {
            return $candidate;
        }
        return null;
    }

    /**
     * Convert "20000-30000,443" into sing-box server_ports format ["20000:30000", "443:443"].
     *
     * @return string[]
     */
    public static function singboxServerPorts(string $portSpec): array
    {
        $result = [];
        foreach (explode(',', $portSpec) as $part) {
            $part = trim($part);
            if ($part === '') {
                continue;
            }
            if (strpos($part, '-') !== false) {
                [$start, $end] = array_map('trim', explode('-', $part, 2));
                if (is_numeric($start) && is_numeric($end)) {
                    $result[] = "{$start}:{$end}";
                }
            } elseif (strpos($part, ':') !== false) {
                $result[] = $part;
            } elseif (is_numeric($part)) {
                $result[] = "{$part}:{$part}";
            }
        }
        return $result;
    }

    public static function surgePortHopping(string $portSpec): string
    {
        $parts = array_values(array_filter(array_map('trim', explode(',', $portSpec)), static function ($p) {
            return $p !== '';
        }));
        return implode(';', $parts);
    }

    public static function alpn(array $server, array $default = []): array
    {
        $ts = self::tlsSettings($server);
        $alpn = $ts['alpn'] ?? null;
        if (is_string($alpn) && trim($alpn) !== '') {
            $alpn = array_values(array_filter(array_map('trim', explode(',', $alpn))));
        }
        if (is_array($alpn) && !empty($alpn)) {
            return array_values($alpn);
        }
        return $default;
    }

    /**
     * Extract normalized QuicParams aligned with v2node Hysteria2 / XHTTP-H3 contract.
     */
    public static function quicParams(array $server): array
    {
        $ns = self::networkSettings($server);
        $raw = [];
        if (is_array($ns['quicParams'] ?? null)) {
            $raw = array_merge($raw, $ns['quicParams']);
        }
        if (is_array($ns['quic_params'] ?? null)) {
            $raw = array_merge($raw, $ns['quic_params']);
        }
        if (is_array($server['quicParams'] ?? null)) {
            $raw = array_merge($raw, $server['quicParams']);
        }
        if (is_array($server['quic_params'] ?? null)) {
            $raw = array_merge($raw, $server['quic_params']);
        }

        $aliases = [
            'bbr_profile' => ['bbr_profile', 'bbrProfile', 'bbr-profile'],
            'init_stream_receive_window' => ['init_stream_receive_window', 'initStreamReceiveWindow', 'initial_stream_receive_window', 'initialStreamReceiveWindow', 'initial-stream-receive-window'],
            'max_stream_receive_window' => ['max_stream_receive_window', 'maxStreamReceiveWindow', 'max-stream-receive-window'],
            'init_conn_receive_window' => ['init_conn_receive_window', 'initConnReceiveWindow', 'init_connection_receive_window', 'initial_connection_receive_window', 'initialConnectionReceiveWindow', 'initial-connection-receive-window'],
            'max_conn_receive_window' => ['max_conn_receive_window', 'maxConnReceiveWindow', 'max_connection_receive_window', 'maxConnectionReceiveWindow', 'max-connection-receive-window'],
            'max_incoming_streams' => ['max_incoming_streams', 'maxIncomingStreams'],
            'max_idle_timeout' => ['max_idle_timeout', 'maxIdleTimeout'],
            'keep_alive_period' => ['keep_alive_period', 'keepAlivePeriod'],
            'disable_path_mtu_discovery' => ['disable_path_mtu_discovery', 'disablePathMTUDiscovery'],
        ];

        $out = [];
        foreach ($aliases as $canonical => $keys) {
            $found = null;
            foreach ($keys as $k) {
                if (array_key_exists($k, $raw) && $raw[$k] !== '' && $raw[$k] !== null) {
                    $found = $raw[$k];
                    break;
                }
                if (array_key_exists($k, $ns) && $ns[$k] !== '' && $ns[$k] !== null) {
                    $found = $ns[$k];
                    break;
                }
                if (array_key_exists($k, $server) && $server[$k] !== '' && $server[$k] !== null) {
                    $found = $server[$k];
                    break;
                }
            }
            if ($found === null) {
                continue;
            }
            if ($canonical === 'bbr_profile') {
                $val = strtolower(trim((string)$found));
                if (in_array($val, ['conservative', 'standard', 'aggressive'], true)) {
                    $out[$canonical] = $val;
                }
            } elseif ($canonical === 'disable_path_mtu_discovery') {
                $out[$canonical] = filter_var($found, FILTER_VALIDATE_BOOLEAN);
            } elseif (in_array($canonical, ['max_idle_timeout', 'keep_alive_period'], true)) {
                $secs = self::parseDurationSeconds($found);
                if ($secs !== null) {
                    $out[$canonical] = $secs;
                }
            } else {
                $intVal = (int)$found;
                if ($intVal > 0) {
                    $out[$canonical] = $intVal;
                }
            }
        }
        return $out;
    }

    /**
     * Normalize integer seconds or Go-style duration strings ("30s", "1m", "1m30s") into positive integer seconds.
     */
    public static function parseDurationSeconds($value): ?int
    {
        if (is_int($value) || is_float($value)) {
            $secs = (int)$value;
            return $secs > 0 ? $secs : null;
        }
        if (!is_string($value)) {
            return null;
        }
        $trimmed = strtolower(trim($value));
        if ($trimmed === '') {
            return null;
        }
        if (is_numeric($trimmed)) {
            $secs = (int)$trimmed;
            return $secs > 0 ? $secs : null;
        }
        if (preg_match('/^(?:(\d+)h)?(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?$/', $trimmed, $m)) {
            $h = isset($m[1]) && $m[1] !== '' ? (int)$m[1] : 0;
            $min = isset($m[2]) && $m[2] !== '' ? (int)$m[2] : 0;
            $s = isset($m[3]) && $m[3] !== '' ? (int)$m[3] : 0;
            $ms = isset($m[4]) && $m[4] !== '' ? (int)$m[4] : 0;
            $total = $h * 3600 + $min * 60 + $s + intdiv($ms, 1000);
            return $total > 0 ? $total : null;
        }
        return null;
    }

    public static function bbrProfile(array $server): ?string
    {
        $qp = self::quicParams($server);
        return $qp['bbr_profile'] ?? null;
    }

    /**
     * Normalize Hysteria2 port-hopping interval.
     * Supports positive integer seconds (e.g. 30, clamped >= 5) or Mihomo random range
     * strings (e.g. "15-30"); invalid, non-positive, or inverted values fall back to $default.
     *
     * @return int|string
     */
    public static function hopInterval(array $server, int $default = 30)
    {
        $ns = self::networkSettings($server);
        $raw = $server['hop_interval']
            ?? $server['hopInterval']
            ?? $ns['hop_interval']
            ?? $ns['hopInterval']
            ?? null;
        if ($raw === null || $raw === '') {
            return $default;
        }
        if (is_int($raw) || is_float($raw)) {
            $val = (int)$raw;
            return $val > 0 ? max(5, $val) : $default;
        }
        if (!is_string($raw)) {
            return $default;
        }
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return $default;
        }
        if (preg_match('/^\d+$/', $trimmed)) {
            $val = (int)$trimmed;
            return $val > 0 ? max(5, $val) : $default;
        }
        if (preg_match('/^(\d+)\s*-\s*(\d+)$/', $trimmed, $m)) {
            $min = (int)$m[1];
            $max = (int)$m[2];
            if ($min <= 0 || $max <= 0 || $min > $max) {
                return $default;
            }
            $min = max(5, $min);
            $max = max(5, $max);
            return $min === $max ? $min : "{$min}-{$max}";
        }
        return $default;
    }

    /**
     * Resolve hop interval as a single positive integer in seconds for clients that
     * do not accept Mihomo's "min-max" range syntax (Sing-box, Surge, Loon, Stash, Shadowrocket).
     */
    public static function hopIntervalSeconds(array $server, int $default = 30): int
    {
        $val = self::hopInterval($server, $default);
        if (is_int($val)) {
            return $val;
        }
        $parts = explode('-', (string)$val, 2);
        $min = (int)$parts[0];
        return $min > 0 ? max(5, $min) : $default;
    }

    /**
     * Extract QUIC/Hysteria2 0-RTT stream fast-open flag, intentionally decoupled from TCP tfo.
     */
    public static function fastOpen(array $server): ?bool
    {
        $ns = self::networkSettings($server);
        foreach (['fast_open', 'fastOpen', 'fast-open'] as $k) {
            if (array_key_exists($k, $server) && $server[$k] !== null && $server[$k] !== '') {
                return filter_var($server[$k], FILTER_VALIDATE_BOOLEAN);
            }
            if (array_key_exists($k, $ns) && $ns[$k] !== null && $ns[$k] !== '') {
                return filter_var($ns[$k], FILTER_VALIDATE_BOOLEAN);
            }
        }
        return null;
    }

    public static function cwnd(array $server): ?int
    {
        $ns = self::networkSettings($server);
        $raw = $server['cwnd'] ?? $ns['cwnd'] ?? null;
        if ($raw === null || $raw === '' || !is_numeric($raw)) {
            return null;
        }
        $val = (int)$raw;
        return $val > 0 ? $val : null;
    }

    public static function tfo(array $server): ?bool
    {
        $ns = self::networkSettings($server);
        foreach (['tfo', 'tcp_fast_open', 'tcpFastOpen'] as $k) {
            if (array_key_exists($k, $server) && $server[$k] !== null && $server[$k] !== '') {
                return filter_var($server[$k], FILTER_VALIDATE_BOOLEAN);
            }
            if (array_key_exists($k, $ns) && $ns[$k] !== null && $ns[$k] !== '') {
                return filter_var($ns[$k], FILTER_VALIDATE_BOOLEAN);
            }
        }
        return null;
    }

    public static function udpOverTcp(array $server): bool
    {
        $ns = self::networkSettings($server);
        foreach (['udp_over_tcp', 'udpOverTcp', 'uot'] as $k) {
            if (array_key_exists($k, $server) && $server[$k] !== null && $server[$k] !== '') {
                return filter_var($server[$k], FILTER_VALIDATE_BOOLEAN);
            }
            if (array_key_exists($k, $ns) && $ns[$k] !== null && $ns[$k] !== '') {
                return filter_var($ns[$k], FILTER_VALIDATE_BOOLEAN);
            }
        }
        return false;
    }

    /**
     * AnyTLS session pool tuning (defaults min_idle_session=2, idle_session_timeout=60 for lower TTFB).
     *
     * @return array{idle_session_check_interval:int,idle_session_timeout:int,min_idle_session:int}
     */
    public static function anytlsSessionConfig(array $server): array
    {
        $ns = self::networkSettings($server);
        $ts = self::tlsSettings($server);
        $pickInt = static function (array $keys, int $default, int $min) use ($server, $ns, $ts): int {
            foreach ($keys as $k) {
                foreach ([$server, $ns, $ts] as $src) {
                    if (array_key_exists($k, $src) && $src[$k] !== null && $src[$k] !== '' && is_numeric($src[$k])) {
                        return max($min, (int)$src[$k]);
                    }
                }
            }
            return $default;
        };

        return [
            'idle_session_check_interval' => $pickInt(['idle_session_check_interval', 'idleSessionCheckInterval'], 30, 5),
            'idle_session_timeout' => $pickInt(['idle_session_timeout', 'idleSessionTimeout'], 60, 5),
            'min_idle_session' => $pickInt(['min_idle_session', 'minIdleSession'], 2, 0),
        ];
    }

    public static function tuicHeartbeatMs(array $server, int $default = 10000): int
    {
        $ns = self::networkSettings($server);
        $raw = $server['heartbeat_interval'] ?? $ns['heartbeat_interval'] ?? $ns['heartbeatInterval'] ?? null;
        if ($raw === null || $raw === '' || !is_numeric($raw)) {
            return $default;
        }
        return max(1000, (int)$raw);
    }

    /**
     * Extract clean host (without port) for DOMAIN,$subs_domain,DIRECT rule.
     */
    public static function subscriptionDomain(string $subsUrl = ''): string
    {
        $rawHost = trim((string)($_SERVER['HTTP_HOST'] ?? ''));
        if ($rawHost !== '') {
            $parsed = parse_url('http://' . $rawHost, PHP_URL_HOST);
            if (is_string($parsed) && $parsed !== '') {
                return trim($parsed, '[]');
            }
            return preg_replace('/:\d+$/', '', $rawHost) ?? $rawHost;
        }
        $fromUrl = parse_url($subsUrl, PHP_URL_HOST);
        return is_string($fromUrl) ? trim($fromUrl, '[]') : '';
    }

    /**
     * Detect pure built-in reject/direct select groups (e.g. "🛑 广告拦截", "🇨🇳 国内")
     * that must never have proxy nodes appended.
     */
    public static function isPureBuiltinPolicyGroup(array $group): bool
    {
        if (strtolower((string)($group['type'] ?? 'select')) !== 'select') {
            return false;
        }
        $members = is_array($group['proxies'] ?? null) ? $group['proxies'] : [];
        if (empty($members)) {
            return false;
        }
        $builtins = ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'];
        $hasRejectOrPass = false;
        foreach ($members as $member) {
            if (!is_string($member)) {
                return false;
            }
            $upper = strtoupper(trim($member));
            if (!in_array($upper, $builtins, true)) {
                return false;
            }
            if (in_array($upper, ['REJECT', 'REJECT-DROP', 'PASS'], true)) {
                $hasRejectOrPass = true;
            }
        }
        return $hasRejectOrPass;
    }

    /**
     * Populate Clash/Mihomo/Stash proxy-groups with active proxy names, preserve pure
     * DIRECT/REJECT policy groups and `use:` proxy-provider groups, cascade-prune empty
     * groups until fixpoint, and rewrite rules referencing pruned groups to DIRECT so
     * generated YAML never contains dangling references.
     *
     * @param array<string,mixed> $config
     * @param string[] $proxyNames
     */
    public static function populateAndPruneClashGroups(array &$config, array $proxyNames): void
    {
        if (!isset($config['proxy-groups']) || !is_array($config['proxy-groups'])) {
            $config['proxy-groups'] = [];
            return;
        }

        $isRegex = static function ($candidate): bool {
            return is_string($candidate) && $candidate !== '' && @preg_match($candidate, '') !== false;
        };

        $groups = [];
        foreach ($config['proxy-groups'] as $group) {
            if (!is_array($group)) {
                continue;
            }
            $hasUse = !empty($group['use']) && is_array($group['use']);
            $hasProxiesKey = array_key_exists('proxies', $group);
            if ($hasUse && (!$hasProxiesKey || $group['proxies'] === null)) {
                $groups[] = $group;
                continue;
            }

            $existing = is_array($group['proxies'] ?? null) ? $group['proxies'] : [];
            $hasRegex = false;
            foreach ($existing as $src) {
                if ($isRegex($src)) {
                    $hasRegex = true;
                    break;
                }
            }

            if ($hasRegex) {
                $resolved = [];
                foreach ($existing as $src) {
                    if ($isRegex($src)) {
                        foreach ($proxyNames as $dst) {
                            if (@preg_match($src, $dst) === 1) {
                                $resolved[] = $dst;
                            }
                        }
                    } else {
                        $resolved[] = $src;
                    }
                }
                $group['proxies'] = array_values(array_unique($resolved));
            } elseif (self::isPureBuiltinPolicyGroup($group)) {
                $group['proxies'] = array_values(array_unique($existing));
            } else {
                $group['proxies'] = array_values(array_unique(array_merge($existing, $proxyNames)));
            }

            $groups[] = $group;
        }

        // Iterative fixpoint pruning: removing an empty group can empty parent groups referencing it.
        $removedNames = [];
        do {
            $newlyRemoved = [];
            $kept = [];
            foreach ($groups as $group) {
                $hasUse = !empty($group['use']) && is_array($group['use']);
                if (empty($group['proxies']) && !$hasUse) {
                    if (isset($group['name']) && is_string($group['name'])) {
                        $newlyRemoved[$group['name']] = true;
                        $removedNames[$group['name']] = true;
                    }
                    continue;
                }
                $kept[] = $group;
            }
            $groups = $kept;

            if (!empty($newlyRemoved)) {
                foreach ($groups as &$group) {
                    if (!isset($group['proxies']) || !is_array($group['proxies'])) {
                        continue;
                    }
                    $group['proxies'] = array_values(array_filter(
                        $group['proxies'],
                        static function ($member) use ($newlyRemoved): bool {
                            return !is_string($member) || !isset($newlyRemoved[$member]);
                        }
                    ));
                }
                unset($group);
            }
        } while (!empty($newlyRemoved));

        $config['proxy-groups'] = array_values($groups);

        if (!empty($removedNames) && isset($config['rules']) && is_array($config['rules'])) {
            foreach ($config['rules'] as $idx => $rule) {
                if (!is_string($rule)) {
                    continue;
                }
                $parts = explode(',', $rule);
                $count = count($parts);
                if ($count < 2) {
                    continue;
                }
                $type = strtoupper(trim($parts[0]));
                if ($type === 'MATCH' || $type === 'FINAL') {
                    $policyIdx = 1;
                } elseif ($count >= 4 && strtolower(trim($parts[$count - 1])) === 'no-resolve') {
                    $policyIdx = $count - 2;
                } else {
                    $policyIdx = $count - 1;
                }
                $policy = trim($parts[$policyIdx] ?? '');
                if (isset($removedNames[$policy])) {
                    $parts[$policyIdx] = 'DIRECT';
                    $config['rules'][$idx] = implode(',', $parts);
                }
            }
        }
    }

    /**
     * Sanitize proxy/group display names so `,`, `=`, and line breaks cannot break
     * Surge/Loon/Surfboard/Shadowrocket INI `[Proxy]` / `[Proxy Group]` syntax.
     */
    public static function sanitizeIniName(string $name, string $fallback = 'Node'): string
    {
        $clean = str_replace(["\r", "\n"], ' ', $name);
        $clean = str_replace([',', '='], '-', $clean);
        $clean = trim(preg_replace('/\s+/', ' ', $clean) ?? $clean);
        return $clean !== '' ? $clean : $fallback;
    }

    /**
     * Build standard subscription HTTP response without raw PHP header() side effects.
     *
     * @param array|\ArrayAccess $user
     */
    public static function makeResponse(string $body, string $contentType, $user, string $appName, array $extraHeaders = [])
    {
        $upload = $user['u'] ?? 0;
        $download = $user['d'] ?? 0;
        $total = $user['transfer_enable'] ?? 0;
        $expire = $user['expired_at'] ?? 0;

        $headers = array_merge([
            'Content-Type' => $contentType,
            'subscription-userinfo' => "upload={$upload}; download={$download}; total={$total}; expire={$expire}",
            'profile-update-interval' => '24',
            'Profile-Title' => 'base64:' . base64_encode($appName),
        ], $extraHeaders);

        return response($body, 200, $headers);
    }
}
