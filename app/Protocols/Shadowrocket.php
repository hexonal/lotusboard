<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use App\Utils\Helper;

class Shadowrocket
{
    public $flag = 'shadowrocket';
    private $servers;
    private $user;

    public function __construct($user, $servers)
    {
        $this->user = $user;
        $this->servers = $servers;
    }

    public function handle()
    {
        // list=1 保留纯节点列表行为，供已导入的客户端和外部引用回退
        if (function_exists('request') && (string)request()->query('list') === '1') {
            return $this->buildNodeList();
        }
        return $this->buildConf();
    }

    public static function isSupported(array $server): bool
    {
        $server = ServerNormalizer::normalize($server);
        if (ServerNormalizer::isXmc($server)) {
            return false;
        }
        if (($server['type'] ?? '') === 'hysteria' && (int)($server['version'] ?? 1) !== 2) {
            return false;
        }
        if (($server['type'] ?? '') === 'anytls' && ServerNormalizer::isReality($server)) {
            return false;
        }
        return true;
    }

    /**
     * Sanitize proxy/group display names so `,`, `=`, and line breaks cannot break
     * Shadowrocket's Surge-style INI `[Proxy]` / `[Proxy Group]` syntax.
     */
    public static function sanitizeIniName(string $name, string $fallback = 'Node'): string
    {
        return ServerNormalizer::sanitizeIniName($name, $fallback);
    }

    /**
     * 下发 Shadowrocket 的 .conf 配置(Surge 风格,含 [Rule] 分流规则)。
     */
    private function buildConf()
    {
        $user = $this->user;
        $appName = (string)config('v2board.app_name', 'V2Board');
        $safeAppName = self::sanitizeIniName($appName, 'V2Board');

        $confPath = null;
        foreach ([
            base_path() . '/resources/rules/custom.shadowrocket.conf',
            base_path() . '/resources/rules/default.shadowrocket.conf',
        ] as $path) {
            if (file_exists($path)) {
                $confPath = $path;
                break;
            }
        }
        if ($confPath === null) {
            return $this->buildNodeList();
        }

        $proxies = '';
        $proxyNames = [];
        foreach ($this->servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!self::isSupported($item)) {
                continue;
            }
            $item['name'] = self::sanitizeIniName((string)($item['name'] ?? 'Node'));
            switch ($item['type']) {
                case 'vless':
                    $line = self::buildVless($user['uuid'], $item);
                    break;
                case 'vmess':
                    $line = Surge::buildVmess($user['uuid'], $item);
                    break;
                case 'trojan':
                    $line = Surge::buildTrojan($user['uuid'], $item);
                    break;
                case 'shadowsocks':
                    $line = Surge::buildShadowsocks($user['uuid'], $item);
                    break;
                case 'hysteria':
                case 'hysteria2':
                    $line = self::buildHysteria2($user['uuid'], $item);
                    break;
                case 'tuic':
                    $line = self::buildTuic($user['uuid'], $item);
                    break;
                case 'anytls':
                    $line = self::buildAnyTLS($user['uuid'], $item);
                    break;
                default:
                    $line = '';
            }
            if ($line === '') continue;
            $proxies .= $line;
            $proxyNames[] = $item['name'];
        }

        $config = file_get_contents($confPath);
        $subsUrl = Helper::getSubscribeUrl($user['token']);
        $subsDomain = trim(ServerNormalizer::subscriptionDomain($subsUrl));
        $proxyGroupStr = implode(', ', $proxyNames);

        $config = str_replace('$subs_link', $subsUrl, $config);
        $config = str_replace('$app_name', $safeAppName, $config);

        if ($subsDomain === '') {
            // Skip DOMAIN,$subs_domain,DIRECT entirely when host cannot be resolved rather than emitting DOMAIN,,DIRECT.
            $config = preg_replace('/^[ \t]*DOMAIN(?:-[A-Z]+)?,\s*\$subs_domain\s*,[^\r\n]*\r?\n?/mi', '', $config) ?? $config;
        } else {
            $safeDomain = str_replace([',', '=', "\r", "\n", ' '], '', $subsDomain);
            $config = str_replace('$subs_domain', $safeDomain, $config);
        }

        $config = str_replace('$proxies', rtrim($proxies), $config);
        $config = self::populateProxyGroupsInConf($config, $proxyNames);

        return ServerNormalizer::makeResponse($config, 'text/plain; charset=utf-8', $user, $appName, [
            'Content-Disposition' => "attachment;filename*=UTF-8''" . rawurlencode($appName) . '.conf',
        ]);
    }

    /**
     * Expand `$proxy_group` and `/regex/` member filters inside `[Proxy Group]` lines
     * (mirroring `ServerNormalizer::populateAndPruneClashGroups()`), deduplicate members
     * in insertion order, cascade-prune empty `url-test`/`fallback`/`load-balance` groups,
     * and fall back empty `select` groups to `DIRECT`.
     *
     * @param string[] $proxyNames
     */
    private static function populateProxyGroupsInConf(string $config, array $proxyNames): string
    {
        $lines = preg_split("/\r\n|\n|\r/", $config);
        if (!is_array($lines)) {
            $fallback = !empty($proxyNames) ? implode(', ', $proxyNames) : 'DIRECT';
            return str_replace('$proxy_group', $fallback, $config);
        }

        $isRegex = static function (string $candidate): bool {
            return strlen($candidate) >= 2 && $candidate[0] === '/' && @preg_match($candidate, '') !== false;
        };

        $section = '';
        $groupLines = [];
        foreach ($lines as $idx => $line) {
            $trimmed = trim($line);
            if ($trimmed !== '' && $trimmed[0] === '[' && substr($trimmed, -1) === ']') {
                $section = strtolower($trimmed);
                continue;
            }
            if ($section === '[proxy group]' && $trimmed !== '' && $trimmed[0] !== '#' && strpos($trimmed, '=') !== false) {
                [$gName, $gDef] = array_map('trim', explode('=', $trimmed, 2));
                $tokens = array_values(array_filter(array_map('trim', explode(',', $gDef)), static function ($t) {
                    return $t !== '';
                }));
                if (empty($tokens)) {
                    continue;
                }
                $type = strtolower(array_shift($tokens));
                $members = [];
                $options = [];
                foreach ($tokens as $tok) {
                    if ($tok === '$proxy_group') {
                        foreach ($proxyNames as $name) {
                            $members[] = $name;
                        }
                    } elseif ($isRegex($tok)) {
                        foreach ($proxyNames as $name) {
                            if (@preg_match($tok, $name) === 1) {
                                $members[] = $name;
                            }
                        }
                    } elseif (strpos($tok, '=') !== false) {
                        $options[] = $tok;
                    } else {
                        $members[] = $tok;
                    }
                }
                $groupLines[$idx] = [
                    'name' => $gName,
                    'type' => $type,
                    'members' => array_values(array_unique($members)),
                    'options' => $options,
                ];
            }
        }

        $removedGroups = [];
        $changed = true;
        while ($changed) {
            $changed = false;
            foreach ($groupLines as $idx => &$g) {
                $filtered = [];
                foreach ($g['members'] as $m) {
                    if (isset($removedGroups[$m])) {
                        continue;
                    }
                    $filtered[] = $m;
                }
                $g['members'] = array_values(array_unique($filtered));
                if (empty($g['members']) && in_array($g['type'], ['url-test', 'fallback', 'load-balance'], true)) {
                    $removedGroups[$g['name']] = true;
                    unset($groupLines[$idx]);
                    $changed = true;
                }
            }
            unset($g);
        }

        $section = '';
        $out = [];
        foreach ($lines as $idx => $line) {
            $trimmed = trim($line);
            if ($trimmed !== '' && $trimmed[0] === '[' && substr($trimmed, -1) === ']') {
                $section = strtolower($trimmed);
                $out[] = $line;
                continue;
            }
            if ($section === '[proxy group]' && $trimmed !== '' && $trimmed[0] !== '#' && strpos($trimmed, '=') !== false) {
                if (!isset($groupLines[$idx])) {
                    continue;
                }
                $g = $groupLines[$idx];
                $members = !empty($g['members']) ? $g['members'] : ['DIRECT'];
                $parts = array_merge([$g['type']], $members, $g['options']);
                $out[] = $g['name'] . ' = ' . implode(', ', $parts);
                continue;
            }
            if ($section === '[rule]' && !empty($removedGroups) && $trimmed !== '' && $trimmed[0] !== '#') {
                $parts = explode(',', $line);
                $count = count($parts);
                if ($count >= 2) {
                    $ruleType = strtoupper(trim($parts[0]));
                    $policyIdx = ($ruleType === 'FINAL' || $ruleType === 'MATCH')
                        ? 1
                        : (($count >= 4 && strtolower(trim($parts[$count - 1])) === 'no-resolve') ? $count - 2 : $count - 1);
                    $policy = trim($parts[$policyIdx] ?? '');
                    if (isset($removedGroups[$policy])) {
                        $parts[$policyIdx] = 'DIRECT';
                        $line = implode(',', $parts);
                    }
                }
            }
            $out[] = $line;
        }

        return implode("\n", $out);
    }

    /**
     * 拼 [Proxy] 段的 VLESS 行（支持 TLS / REALITY / pqv / spx / Encryption / ECH / WS / gRPC / XHTTP / HTTPUpgrade）。
     */
    public static function buildVless($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $name = self::sanitizeIniName((string)($server['name'] ?? 'Node'));
        $network = (string)($server['network'] ?? 'tcp');
        $config = [
            "{$name}=vless",
            "{$server['host']}",
            (string)ServerNormalizer::firstPort($server),
            "username={$uuid}",
        ];

        $tlsMode = ServerNormalizer::tlsMode($server);
        if ($tlsMode > 0) {
            $config[] = 'tls=true';
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $config[] = "sni={$sni}";
            }
            if ($tlsMode === 2) {
                $config[] = 'security=reality';
                $pbk = ServerNormalizer::publicKey($server);
                $sid = ServerNormalizer::shortId($server);
                $spx = ServerNormalizer::spiderX($server);
                $pqv = ServerNormalizer::mldsa65Verify($server);
                if ($pbk !== '') $config[] = "pbk={$pbk}";
                if ($sid !== '') $config[] = "sid={$sid}";
                if ($spx !== '') $config[] = "spx={$spx}";
                if ($pqv !== '') $config[] = "pqv={$pqv}";
                $config[] = 'fp=' . ServerNormalizer::fingerprint($server, 'chrome');
            } else {
                $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
            }
        }

        $encryption = ServerNormalizer::vlessEncryptionString($server);
        if ($encryption !== null) {
            $config[] = "encryption={$encryption}";
        }

        $echMode = ServerNormalizer::echMode($server);
        if ($echMode === 'cloudflare') {
            $config[] = 'ech=cloudflare-ech.com+https://doh.pub/dns-query';
        } elseif ($echMode === 'custom') {
            $echB64 = ServerNormalizer::echConfigBase64($server);
            if ($echB64 !== null) {
                $config[] = "ech={$echB64}";
            }
        }

        if (!empty($server['flow']) && $network !== 'xhttp') {
            $config[] = "flow={$server['flow']}";
        }

        $ns = $server['network_settings'];
        if ($network === 'ws') {
            $config[] = 'ws=true';
            if (!empty($ns['path'])) {
                $config[] = "ws-path={$ns['path']}";
            }
            if (!empty($ns['headers']['Host'])) {
                $config[] = "ws-headers=Host:{$ns['headers']['Host']}";
            }
        } elseif ($network === 'grpc') {
            $config[] = 'grpc=true';
            if (!empty($ns['serviceName'])) {
                $config[] = "grpc-service-name={$ns['serviceName']}";
            }
        } elseif ($network === 'xhttp') {
            $config[] = 'obfs=xhttp';
            if (!empty($ns['host'])) {
                $config[] = "obfsParam={$ns['host']}";
            }
            if (!empty($ns['path'])) {
                $config[] = "path={$ns['path']}";
            }
            if (!empty($ns['mode'])) {
                $config[] = "mode={$ns['mode']}";
            }
            if (!empty($ns['extra'])) {
                $config[] = 'extra=' . rawurlencode(json_encode($ns['extra'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
            }
        } elseif ($network === 'httpupgrade') {
            $config[] = 'obfs=httpupgrade';
            $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
            if ($host !== '') {
                $config[] = "obfsParam={$host}";
            }
            if (!empty($ns['path'])) {
                $config[] = "path={$ns['path']}";
            }
        }

        $config[] = 'tfo=true';
        $config[] = 'udp-relay=true';
        return implode(',', $config) . "\r\n";
    }

    /**
     * Build Shadowrocket `[Proxy]` INI Hysteria2 line.
     * Note: `fast-open` is QUIC 0-RTT stream open and is intentionally decoupled from TCP `tfo`.
     */
    public static function buildHysteria2($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $name = self::sanitizeIniName((string)($server['name'] ?? 'Node'));
        $config = [
            "{$name}=hysteria2",
            "{$server['host']}",
            (string)ServerNormalizer::firstPort($server),
            "password={$password}",
        ];
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $config[] = "obfs={$server['obfs']}";
            $config[] = "obfs-password={$server['obfs_password']}";
        }
        $mport = ServerNormalizer::portHoppingRange($server);
        if ($mport !== null) {
            $config[] = "mport={$mport}";
            $config[] = 'hop-interval=' . ServerNormalizer::hopIntervalSeconds($server, 30);
        }
        if (!empty($server['up_mbps']) && (int)$server['up_mbps'] > 0) {
            $config[] = 'download-bandwidth=' . (int)$server['up_mbps'];
        }
        if (!empty($server['down_mbps']) && (int)$server['down_mbps'] > 0) {
            $config[] = 'upload-bandwidth=' . (int)$server['down_mbps'];
        }
        if (ServerNormalizer::fastOpen($server) !== false) {
            $config[] = 'fast-open=true';
        }
        $config[] = 'udp-relay=true';
        return implode(',', $config) . "\r\n";
    }

    public static function buildTuic($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $name = self::sanitizeIniName((string)($server['name'] ?? 'Node'));
        $alpn = ServerNormalizer::alpn($server, ['h3'])[0];
        $config = [
            "{$name}=tuic-v5",
            "{$server['host']}",
            (string)ServerNormalizer::firstPort($server),
            "uuid={$password}",
            "password={$password}",
            "alpn={$alpn}",
            'congestion-controller=' . (!empty($server['congestion_control']) ? $server['congestion_control'] : 'bbr'),
            'udp-relay-mode=' . (!empty($server['udp_relay_mode']) ? $server['udp_relay_mode'] : 'native'),
            'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false'),
        ];
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        return implode(',', $config) . "\r\n";
    }

    public static function buildAnyTLS($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $name = self::sanitizeIniName((string)($server['name'] ?? 'Node'));
        $config = [
            "{$name}=anytls",
            "{$server['host']}",
            (string)ServerNormalizer::firstPort($server),
            "password={$password}",
            'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false'),
            'reuse=true',
            'tfo=true',
            'udp-relay=true',
        ];
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        return implode(',', $config) . "\r\n";
    }

    private function buildNodeList()
    {
        $user = $this->user;
        $appName = config('v2board.app_name', 'V2Board');

        $uri = '';
        $upload = round(($user['u'] ?? 0) / (1024 * 1024 * 1024), 2);
        $download = round(($user['d'] ?? 0) / (1024 * 1024 * 1024), 2);
        $totalTraffic = round(($user['transfer_enable'] ?? 0) / (1024 * 1024 * 1024), 2);
        $expiredDate = !empty($user['expired_at']) ? date('Y-m-d', $user['expired_at']) : 'Never';
        $uri .= "STATUS=🚀↑:{$upload}GB,↓:{$download}GB,TOT:{$totalTraffic}GB💡Expires:{$expiredDate}\r\n";

        foreach ($this->servers as $rawServer) {
            $server = ServerNormalizer::normalize($rawServer);
            if (!self::isSupported($server)) {
                continue;
            }
            if ($server['type'] === 'vmess') {
                $uri .= self::buildVmessUri($user['uuid'], $server);
            } elseif ($server['type'] === 'vless') {
                $uri .= self::buildVlessUri($user['uuid'], $server);
            } elseif ($server['type'] === 'hysteria2' || ($server['type'] === 'hysteria' && (int)($server['version'] ?? 1) === 2)) {
                $uri .= self::buildHysteria2Uri($user['uuid'], $server);
            } else {
                $uri .= Helper::buildUri($user['uuid'], $server, ['include_finalmask' => false]);
            }
        }
        return ServerNormalizer::makeResponse(base64_encode($uri), 'text/plain; charset=utf-8', $user, $appName);
    }

    /**
     * Append Shadowrocket-specific query parameters to a standard URI without polluting shared Helper::build*Uri().
     */
    private static function appendUriParams(string $uri, array $extraParams): string
    {
        $extraParams = array_filter($extraParams, static function ($v) {
            return $v !== null && $v !== '';
        });
        if ($uri === '' || empty($extraParams)) {
            return $uri;
        }
        $trimmed = rtrim($uri, "\r\n");
        $hashPos = strpos($trimmed, '#');
        $base = $hashPos === false ? $trimmed : substr($trimmed, 0, $hashPos);
        $fragment = $hashPos === false ? '' : substr($trimmed, $hashPos);
        $sep = strpos($base, '?') === false ? '?' : '&';
        $extraQuery = http_build_query($extraParams, '', '&', PHP_QUERY_RFC3986);
        return "{$base}{$sep}{$extraQuery}{$fragment}\r\n";
    }

    /**
     * Shadowrocket `?list=1` VLESS URI: extends standard Xray URI with Shadowrocket-only
     * parameters (`tfo=1`, `udp=1`, `peer=`) scoped strictly to Shadowrocket.
     */
    public static function buildVlessUri($uuid, $server): string
    {
        $server = ServerNormalizer::normalize($server);
        $baseUri = Helper::buildVlessUri($uuid, $server, ['include_finalmask' => false]);
        if ($baseUri === '') {
            return '';
        }
        $extra = [
            'tfo' => 1,
            'udp' => 1,
        ];
        if (ServerNormalizer::tlsMode($server) > 0) {
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $extra['peer'] = $sni;
            }
        }
        return self::appendUriParams($baseUri, $extra);
    }

    /**
     * Shadowrocket `?list=1` Hysteria2 URI: preserves client-perspective `upmbps`/`downmbps`
     * from Helper::buildHysteria2Uri(), translates `hop_interval` -> Shadowrocket `hop-interval`,
     * and adds `fast-open=1` strictly inside Shadowrocket without duplicating query parameters.
     */
    public static function buildHysteria2Uri($password, $server): string
    {
        $server = ServerNormalizer::normalize($server);
        $baseUri = Helper::buildHysteria2Uri($password, $server);
        if ($baseUri === '') {
            return '';
        }
        $trimmed = rtrim($baseUri, "\r\n");
        $hashPos = strpos($trimmed, '#');
        $withoutFrag = $hashPos === false ? $trimmed : substr($trimmed, 0, $hashPos);
        $fragment = $hashPos === false ? '' : substr($trimmed, $hashPos);
        $qPos = strpos($withoutFrag, '?');
        $prefix = $qPos === false ? $withoutFrag : substr($withoutFrag, 0, $qPos);
        $queryStr = $qPos === false ? '' : substr($withoutFrag, $qPos + 1);

        $params = [];
        if ($queryStr !== '') {
            parse_str($queryStr, $params);
        }
        unset($params['hop_interval']);

        if (!empty($server['down_mbps']) && (int)$server['down_mbps'] > 0) {
            $params['upmbps'] = (int)$server['down_mbps'];
        }
        if (!empty($server['up_mbps']) && (int)$server['up_mbps'] > 0) {
            $params['downmbps'] = (int)$server['up_mbps'];
        }
        if (ServerNormalizer::portHoppingRange($server) !== null) {
            $params['hop-interval'] = ServerNormalizer::hopIntervalSeconds($server, 30);
        }
        if (ServerNormalizer::fastOpen($server) !== false) {
            $params['fast-open'] = 1;
        }
        $query = http_build_query($params, '', '&', PHP_QUERY_RFC3986);
        return "{$prefix}?{$query}{$fragment}\r\n";
    }

    /** 节点列表模式专用: 拼 vmess:// 分享链接 */
    public static function buildVmessUri($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $port = ServerNormalizer::firstPort($server);
        $userinfo = base64_encode('auto:' . $uuid . '@' . Helper::formatHost($server['host']) . ':' . $port);
        $config = [
            'tfo' => 1,
            'remark' => $server['name'],
            'alterId' => 0,
        ];
        $sni = ServerNormalizer::serverName($server);
        if (ServerNormalizer::tlsMode($server) > 0) {
            $config['tls'] = 1;
            $config['allowInsecure'] = ServerNormalizer::allowInsecure($server) ? 1 : 0;
            if ($sni !== '') {
                $config['peer'] = $sni;
                $config['sni'] = $sni;
            }
            $echMode = ServerNormalizer::echMode($server);
            if ($echMode === 'cloudflare') {
                $config['ech'] = 'cloudflare-ech.com+https://doh.pub/dns-query';
            } elseif ($echMode === 'custom') {
                $echB64 = ServerNormalizer::echConfigBase64($server);
                if ($echB64 !== null) {
                    $config['ech'] = $echB64;
                }
            }
        }

        $network = (string)($server['network'] ?? 'tcp');
        $ns = $server['network_settings'];

        if ($network === 'tcp') {
            if (!empty($ns['header']['type'])) {
                $config['obfs'] = $ns['header']['type'];
            }
            if (!empty($ns['header']['request']['path'][0])) {
                $config['path'] = $ns['header']['request']['path'][0];
            }
            if (isset($ns['header']['request']['headers']['Host'][0])) {
                $config['obfsParam'] = $ns['header']['request']['headers']['Host'][0];
            }
        } elseif ($network === 'ws') {
            $config['obfs'] = 'websocket';
            if (!empty($ns['path'])) $config['path'] = $ns['path'];
            if (!empty($ns['headers']['Host'])) $config['obfsParam'] = $ns['headers']['Host'];
            if (isset($ns['security'])) $config['method'] = $ns['security'];
        } elseif ($network === 'grpc') {
            $config['obfs'] = 'grpc';
            if (!empty($ns['serviceName'])) $config['path'] = $ns['serviceName'];
            $config['host'] = $sni !== '' ? $sni : $server['host'];
        } elseif ($network === 'httpupgrade') {
            $config['obfs'] = 'httpupgrade';
            if (!empty($ns['path'])) $config['path'] = $ns['path'];
            $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
            if ($host !== '') $config['obfsParam'] = $host;
        } elseif ($network === 'xhttp') {
            $config['obfs'] = 'xhttp';
            if (!empty($ns['path'])) $config['path'] = $ns['path'];
            if (!empty($ns['host'])) $config['obfsParam'] = $ns['host'];
            if (!empty($ns['mode'])) $config['mode'] = $ns['mode'];
            if (!empty($ns['extra'])) {
                $config['extra'] = json_encode($ns['extra'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            }
        }
        $query = http_build_query($config, '', '&', PHP_QUERY_RFC3986);
        return "vmess://{$userinfo}?{$query}\r\n";
    }
}
