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
     * 下发 Shadowrocket 的 .conf 配置(Surge 风格,含 [Rule] 分流规则)。
     */
    private function buildConf()
    {
        $user = $this->user;
        $appName = config('v2board.app_name', 'V2Board');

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
        $proxyGroup = '';
        foreach ($this->servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!self::isSupported($item)) {
                continue;
            }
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
            $proxyGroup .= $item['name'] . ', ';
        }

        $config = file_get_contents($confPath);
        $subsUrl = Helper::getSubscribeUrl($user['token']);
        $proxyGroupStr = rtrim($proxyGroup, ', ');
        if ($proxyGroupStr === '') {
            $proxyGroupStr = 'DIRECT';
        }
        $config = str_replace('$subs_link', $subsUrl, $config);
        $config = str_replace('$subs_domain', ServerNormalizer::subscriptionDomain($subsUrl), $config);
        $config = str_replace('$proxies', rtrim($proxies), $config);
        $config = str_replace('$proxy_group', $proxyGroupStr, $config);
        $config = str_replace('$app_name', $appName, $config);

        return ServerNormalizer::makeResponse($config, 'text/plain; charset=utf-8', $user, $appName, [
            'Content-Disposition' => "attachment;filename*=UTF-8''" . rawurlencode($appName) . '.conf',
        ]);
    }

    /**
     * 拼 [Proxy] 段的 VLESS 行（支持 TLS / REALITY / pqv / spx / Encryption / ECH / WS / gRPC / XHTTP / HTTPUpgrade）。
     */
    public static function buildVless($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $config = [
            "{$server['name']}=vless",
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

        if (!empty($server['flow'])) {
            $config[] = "flow={$server['flow']}";
        }

        $network = (string)($server['network'] ?? 'tcp');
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
        $config[] = 'udp=true';
        return implode(',', $config) . "\r\n";
    }

    public static function buildHysteria2($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $config = [
            "{$server['name']}=hysteria2",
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
        }
        if (!empty($server['up_mbps']) && (int)$server['up_mbps'] > 0) {
            $config[] = "download-bandwidth={$server['up_mbps']}";
        }
        if (!empty($server['down_mbps']) && (int)$server['down_mbps'] > 0) {
            $config[] = "upload-bandwidth={$server['down_mbps']}";
        }
        if (ServerNormalizer::tfo($server) === true) {
            $config[] = 'fast-open=true';
        }
        $config[] = 'udp-relay=true';
        return implode(',', $config) . "\r\n";
    }

    public static function buildTuic($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $alpn = ServerNormalizer::alpn($server, ['h3'])[0];
        $config = [
            "{$server['name']}=tuic-v5",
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
        $config = [
            "{$server['name']}=anytls",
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
            } else {
                $uri .= Helper::buildUri($user['uuid'], $server, ['include_finalmask' => false]);
            }
        }
        return ServerNormalizer::makeResponse(base64_encode($uri), 'text/plain; charset=utf-8', $user, $appName);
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
