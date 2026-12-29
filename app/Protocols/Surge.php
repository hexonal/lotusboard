<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use App\Utils\Helper;

class Surge
{
    public $flag = 'surge';
    private $servers;
    private $user;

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
                return true;
            case 'vmess':
                return in_array($network, ['', 'tcp', 'ws'], true);
            case 'vless':
                if (!in_array($network, ['', 'tcp', 'raw', 'ws', 'grpc', 'xhttp'], true)) {
                    return false;
                }
                // Surge does not allow XTLS Vision with gRPC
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
                $proxyGroup .= $item['name'] . ', ';
            }
        }

        $defaultConfig = base_path() . '/resources/rules/default.surge.conf';
        $customConfig = base_path() . '/resources/rules/custom.surge.conf';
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

        $config = [
            "{$server['name']}=ss",
            $server['host'],
            $server['port'],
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
        $config[] = 'tfo=false';
        $config[] = 'udp-relay=true';

        return implode(',', $config) . "\r\n";
    }

    public static function buildVmess($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $ns = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';

        $config = [
            "{$server['name']}=vmess",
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
            if (ServerNormalizer::echMode($server) === 'custom') {
                $config[] = 'ech-config=' . ServerNormalizer::echConfigBase64($server);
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

    /**
     * Surge iOS 6.0+ / Mac 6.12+ VLESS support (REALITY, Vision, VLESS Encryption, WS, gRPC, XHTTP, ECH).
     */
    public static function buildVless($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $ns = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';
        $tlsMode = ServerNormalizer::tlsMode($server);
        $sni = ServerNormalizer::serverName($server);

        $config = [
            "{$server['name']}=vless",
            "{$server['host']}",
            "{$server['port']}",
            "username={$uuid}",
        ];

        if (!empty($server['flow'])) {
            $config[] = "flow={$server['flow']}";
        }

        $encryption = ServerNormalizer::vlessEncryptionString($server);
        if ($encryption !== null) {
            $config[] = "encryption={$encryption}";
        }

        if ($tlsMode === 2) {
            // REALITY implies TLS 1.3 in Surge; do NOT emit skip-cert-verify or ech-config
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
            if (ServerNormalizer::echMode($server) === 'custom') {
                $config[] = 'ech-config=' . ServerNormalizer::echConfigBase64($server);
            }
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

        $config = [
            "{$server['name']}=trojan",
            "{$server['host']}",
            "{$server['port']}",
            "password={$password}",
        ];
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');

        if (ServerNormalizer::echMode($server) === 'custom') {
            $config[] = 'ech-config=' . ServerNormalizer::echConfigBase64($server);
        }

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

    // 参考文档: https://manual.nssurge.com/policy/proxy.html
    public static function buildHysteria($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $firstPort = ServerNormalizer::firstPort($server);
        $sni = ServerNormalizer::serverName($server);

        $config = [
            "{$server['name']}=hysteria2",
            "{$server['host']}",
            "{$firstPort}",
            "password={$password}",
        ];

        $downMbps = (int)($server['up_mbps'] ?? 0);
        if ($downMbps > 0) {
            $config[] = "download-bandwidth={$downMbps}";
        }
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');

        $hopping = ServerNormalizer::portHoppingRange($server);
        if ($hopping !== null) {
            $config[] = 'port-hopping=' . ServerNormalizer::surgePortHopping($hopping);
            $hopInterval = ServerNormalizer::hopIntervalSeconds($server, 30);
            $config[] = "port-hopping-interval={$hopInterval}";
        }

        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $config[] = "salamander-password={$server['obfs_password']}";
        }

        if (ServerNormalizer::echMode($server) === 'custom') {
            $config[] = 'ech-config=' . ServerNormalizer::echConfigBase64($server);
        }

        return implode(',', $config) . "\r\n";
    }

    public static function buildTuic($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $firstPort = ServerNormalizer::firstPort($server);
        $sni = ServerNormalizer::serverName($server);
        $alpn = ServerNormalizer::alpn($server, ['h3']);

        $config = [
            "{$server['name']}=tuic-v5",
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

        $hopping = ServerNormalizer::portHoppingRange($server);
        if ($hopping !== null) {
            $config[] = 'port-hopping=' . ServerNormalizer::surgePortHopping($hopping);
        }

        if (ServerNormalizer::echMode($server) === 'custom') {
            $config[] = 'ech-config=' . ServerNormalizer::echConfigBase64($server);
        }

        return implode(',', $config) . "\r\n";
    }

    public static function buildAnyTLS($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $sni = ServerNormalizer::serverName($server);

        $config = [
            "{$server['name']}=anytls",
            "{$server['host']}",
            "{$server['port']}",
            "password={$password}",
            'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false'),
            'reuse=true',
            'tfo=true',
        ];

        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        if (ServerNormalizer::echMode($server) === 'custom') {
            $config[] = 'ech-config=' . ServerNormalizer::echConfigBase64($server);
        }

        return implode(', ', $config) . "\r\n";
    }
}
