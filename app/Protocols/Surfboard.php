<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use App\Utils\Helper;

class Surfboard
{
    public $flag = 'surfboard';
    private $servers;
    private $user;

    private const SUPPORTED_SS_CIPHERS = [
        'aes-128-gcm',
        'aes-192-gcm',
        'aes-256-gcm',
        'chacha20-ietf-poly1305',
        '2022-blake3-aes-128-gcm',
        '2022-blake3-aes-256-gcm',
        '2022-blake3-chacha20-poly1305',
    ];

    public function __construct($user, $servers)
    {
        $this->user = $user;
        $this->servers = $servers;
    }

    public static function isSupported(array $server): bool
    {
        $server = ServerNormalizer::normalize($server);
        if (ServerNormalizer::isXmc($server)) {
            return false;
        }
        $type = $server['type'] ?? '';
        $network = $server['network'] ?? 'tcp';

        if ($network === 'httpupgrade') {
            return false;
        }
        if ($type === 'hysteria' && (int)($server['version'] ?? 2) !== 2) {
            return false;
        }
        if ($type === 'anytls' && ServerNormalizer::isReality($server)) {
            return false;
        }
        if ($type === 'trojan' && ServerNormalizer::isReality($server)) {
            return false;
        }
        if (ServerNormalizer::isReality($server) && ServerNormalizer::hasMldsa65Verify($server)) {
            return false;
        }

        switch ($type) {
            case 'shadowsocks':
                return in_array($server['cipher'] ?? '', self::SUPPORTED_SS_CIPHERS, true);
            case 'vmess':
                return in_array($network, ['', 'tcp', 'ws'], true);
            case 'vless':
                if (ServerNormalizer::hasVlessEncryption($server)) {
                    return false;
                }
                if (!in_array($network, ['', 'tcp', 'raw', 'ws', 'grpc', 'xhttp'], true)) {
                    return false;
                }
                if ($network === 'grpc' && !empty($server['flow'])) {
                    return false;
                }
                return true;
            case 'trojan':
                return in_array($network, ['', 'tcp', 'raw', 'ws'], true);
            case 'hysteria':
            case 'hysteria2':
            case 'tuic':
            case 'anytls':
                return true;
            default:
                return false;
        }
    }

    public function handle()
    {
        $servers = $this->servers;
        $user = $this->user;

        $appName = config('v2board.app_name', 'V2Board');
        $proxies = '';
        $proxyGroup = '';

        foreach ($servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!self::isSupported($item)) {
                continue;
            }
            $line = '';
            switch ($item['type']) {
                case 'shadowsocks':
                    $line = self::buildShadowsocks($user['uuid'], $item);
                    break;
                case 'vmess':
                    $line = self::buildVmess($user['uuid'], $item);
                    break;
                case 'vless':
                    $line = self::buildVless($user['uuid'], $item);
                    break;
                case 'trojan':
                    $line = self::buildTrojan($user['uuid'], $item);
                    break;
                case 'hysteria':
                case 'hysteria2':
                    $line = self::buildHysteria($user['uuid'], $item);
                    break;
                case 'tuic':
                    $line = self::buildTuic($user['uuid'], $item);
                    break;
                case 'anytls':
                    $line = self::buildAnyTLS($user['uuid'], $item);
                    break;
            }
            if ($line !== '') {
                $proxies .= $line;
                $proxyGroup .= ServerNormalizer::sanitizeIniName((string)($item['name'] ?? 'Node')) . ', ';
            }
        }

        $defaultConfig = base_path() . '/resources/rules/default.surfboard.conf';
        $customConfig = base_path() . '/resources/rules/custom.surfboard.conf';
        if (file_exists($customConfig)) {
            $config = file_get_contents($customConfig);
        } else {
            $config = file_get_contents($defaultConfig);
        }

        $subsURL = Helper::getSubscribeUrl($user['token']);
        $subsDomain = ServerNormalizer::subscriptionDomain($subsURL);
        $proxyGroupStr = rtrim($proxyGroup, ', ');
        if ($proxyGroupStr === '') {
            $proxyGroupStr = 'DIRECT';
        }

        $config = str_replace('$subs_link', $subsURL, $config);
        $config = str_replace('$subs_domain', $subsDomain, $config);
        $config = str_replace('$proxies', $proxies, $config);
        $config = str_replace('$proxy_group', $proxyGroupStr, $config);

        $upload = round(($user['u'] ?? 0) / (1024 * 1024 * 1024), 2);
        $download = round(($user['d'] ?? 0) / (1024 * 1024 * 1024), 2);
        $useTraffic = round($upload + $download, 2);
        $totalTraffic = round(($user['transfer_enable'] ?? 0) / (1024 * 1024 * 1024), 2);
        $remainingTraffic = max(0, round($totalTraffic - $useTraffic, 2));
        $expireDate = empty($user['expired_at']) ? '长期有效' : date('Y-m-d H:i:s', $user['expired_at']);
        $subscribeInfo = "title={$appName}订阅信息, content=上传流量：{$upload}GB\\n下载流量：{$download}GB\\n剩余流量：{$remainingTraffic}GB\\n套餐流量：{$totalTraffic}GB\\n到期时间：{$expireDate}";
        $config = str_replace('$subscribe_info', $subscribeInfo, $config);

        return ServerNormalizer::makeResponse($config, 'text/plain; charset=utf-8', $user, $appName, [
            'Content-Disposition' => "attachment;filename*=UTF-8''" . rawurlencode($appName) . '.conf',
        ]);
    }

    public static function buildShadowsocks($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $password = ServerNormalizer::ss2022Password((string)$password, $server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=ss",
            "{$server['host']}",
            "{$server['port']}",
            "encrypt-method={$server['cipher']}",
            "password={$password}",
        ];
        $obfs = ServerNormalizer::ssHttpObfs($server);
        if ($obfs !== null) {
            $config[] = 'obfs=http';
            if ($obfs['host'] !== '') {
                $config[] = "obfs-host={$obfs['host']}";
            }
            if ($obfs['path'] !== '') {
                $config[] = "obfs-uri={$obfs['path']}";
            }
        }
        $config[] = 'tfo=true';
        $config[] = 'udp-relay=true';

        return implode(',', $config) . "\r\n";
    }

    public static function buildVmess($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $ns = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=vmess",
            "{$server['host']}",
            "{$server['port']}",
            "username={$uuid}",
            'vmess-aead=true',
            'tfo=true',
            'udp-relay=true',
        ];

        if (ServerNormalizer::tlsMode($server) === 1) {
            $config[] = 'tls=true';
            $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $config[] = "sni={$sni}";
            }
        }
        if ($network === 'ws') {
            $config[] = 'ws=true';
            if (!empty($ns['path'])) {
                $config[] = "ws-path={$ns['path']}";
            }
            if (!empty($ns['headers']['Host'])) {
                $config[] = "ws-headers=Host:{$ns['headers']['Host']}";
            }
            if (!empty($ns['security'])) {
                $config[] = "encrypt-method={$ns['security']}";
            }
        }

        return implode(',', $config) . "\r\n";
    }

    public static function buildVless($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $ns = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';
        $tlsMode = ServerNormalizer::tlsMode($server);
        $sni = ServerNormalizer::serverName($server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=vless",
            "{$server['host']}",
            "{$server['port']}",
            "username={$uuid}",
        ];

        if (!empty($server['flow'])) {
            $config[] = "flow={$server['flow']}";
        }

        if ($tlsMode === 2) {
            if ($sni !== '') {
                $config[] = "sni={$sni}";
            }
            $pbk = ServerNormalizer::publicKey($server);
            if ($pbk !== '') {
                $config[] = "reality-public-key={$pbk}";
            }
            $sid = ServerNormalizer::shortId($server);
            if ($sid !== '') {
                $config[] = "reality-short-id={$sid}";
            }
            $config[] = 'client-fingerprint=' . ServerNormalizer::fingerprint($server, 'chrome');
        } elseif ($tlsMode === 1) {
            $config[] = 'tls=true';
            if ($sni !== '') {
                $config[] = "sni={$sni}";
            }
            $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
        }

        switch ($network) {
            case 'ws':
                $config[] = 'ws=true';
                if (!empty($ns['path'])) {
                    $config[] = "ws-path={$ns['path']}";
                }
                if (!empty($ns['headers']['Host'])) {
                    $config[] = "ws-headers=Host:{$ns['headers']['Host']}";
                }
                break;
            case 'grpc':
                $config[] = 'grpc=true';
                if (!empty($ns['serviceName'])) {
                    $config[] = "grpc-service-name={$ns['serviceName']}";
                }
                break;
            case 'xhttp':
                $config[] = 'xhttp=true';
                if (!empty($ns['path'])) {
                    $config[] = "xhttp-path={$ns['path']}";
                }
                $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
                if ($host !== '') {
                    $config[] = "xhttp-host={$host}";
                }
                if (!empty($ns['mode'])) {
                    $config[] = "xhttp-mode={$ns['mode']}";
                }
                break;
        }

        $config[] = 'tfo=true';
        $config[] = 'udp-relay=true';

        return implode(',', $config) . "\r\n";
    }

    public static function buildTrojan($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $ns = ServerNormalizer::networkSettings($server);
        $sni = ServerNormalizer::serverName($server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=trojan",
            "{$server['host']}",
            "{$server['port']}",
            "password={$password}",
        ];
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');

        if (($server['network'] ?? 'tcp') === 'ws') {
            $config[] = 'ws=true';
            if (!empty($ns['path'])) {
                $config[] = "ws-path={$ns['path']}";
            }
            if (!empty($ns['headers']['Host'])) {
                $config[] = "ws-headers=Host:{$ns['headers']['Host']}";
            }
        }
        $config[] = 'tfo=true';
        $config[] = 'udp-relay=true';

        return implode(',', $config) . "\r\n";
    }

    public static function buildHysteria($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $firstPort = ServerNormalizer::firstPort($server);
        $sni = ServerNormalizer::serverName($server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=hysteria2",
            "{$server['host']}",
            "{$firstPort}",
            "password={$password}",
        ];
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');

        $downMbps = (int)($server['up_mbps'] ?? 0);
        if ($downMbps > 0) {
            $config[] = "download-bandwidth={$downMbps}";
        }
        $hopping = ServerNormalizer::portHoppingRange($server);
        if ($hopping !== null) {
            $config[] = 'port-hopping=' . ServerNormalizer::surgePortHopping($hopping);
            $config[] = 'port-hopping-interval=' . ServerNormalizer::hopIntervalSeconds($server, 30);
        }
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $config[] = "obfs={$server['obfs']}";
            $config[] = "obfs-password={$server['obfs_password']}";
        }

        return implode(',', $config) . "\r\n";
    }

    public static function buildTuic($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $firstPort = ServerNormalizer::firstPort($server);
        $sni = ServerNormalizer::serverName($server);
        $alpn = ServerNormalizer::alpn($server, ['h3']);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=tuic-v5",
            "{$server['host']}",
            "{$firstPort}",
            "uuid={$uuid}",
            "password={$uuid}",
            'alpn=' . $alpn[0],
        ];
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');

        return implode(',', $config) . "\r\n";
    }

    public static function buildAnyTLS($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $sni = ServerNormalizer::serverName($server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=anytls",
            "{$server['host']}",
            "{$server['port']}",
            "password={$password}",
            'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false'),
        ];

        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'reuse=false';

        return implode(', ', $config) . "\r\n";
    }
}
