<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;

class Loon
{
    public $flag = 'loon';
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
            case 'trojan':
                return in_array($network, ['', 'tcp', 'raw', 'ws', 'grpc', 'xhttp'], true);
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
        $uri = '';

        foreach ($servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!self::isSupported($item)) {
                continue;
            }
            switch ($item['type']) {
                case 'shadowsocks':
                    $uri .= self::buildShadowsocks($user['uuid'], $item);
                    break;
                case 'vmess':
                    $uri .= self::buildVmess($user['uuid'], $item);
                    break;
                case 'vless':
                    $uri .= self::buildVless($user['uuid'], $item);
                    break;
                case 'trojan':
                    $uri .= self::buildTrojan($user['uuid'], $item);
                    break;
                case 'hysteria':
                case 'hysteria2':
                    $uri .= self::buildHysteria($user['uuid'], $item);
                    break;
                case 'tuic':
                    $uri .= self::buildTuic($user['uuid'], $item);
                    break;
                case 'anytls':
                    $uri .= self::buildAnytls($user['uuid'], $item);
                    break;
            }
        }

        return ServerNormalizer::makeResponse($uri, 'text/plain; charset=utf-8', $user, $appName);
    }

    public static function buildShadowsocks($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $password = ServerNormalizer::ss2022Password((string)$password, $server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=Shadowsocks",
            $server['host'],
            $server['port'],
            $server['cipher'],
            "\"{$password}\"",
        ];

        $obfs = ServerNormalizer::ssHttpObfs($server);
        if ($obfs !== null) {
            $config[] = 'obfs-name=http';
            if ($obfs['host'] !== '') {
                $config[] = "obfs-host={$obfs['host']}";
            }
            if ($obfs['path'] !== '') {
                $config[] = "obfs-uri={$obfs['path']}";
            }
        }
        $config[] = 'fast-open=false';
        $config[] = 'udp=true';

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
            $ns['security'] ?? 'auto',
            "\"{$uuid}\"",
            'fast-open=false',
            'udp=true',
            'alterId=0',
        ];

        if ($network === 'tcp' || $network === '') {
            if (($ns['header']['type'] ?? '') === 'http') {
                $config[] = 'transport=http';
                if (!empty($ns['header']['request']['path'][0])) {
                    $config[] = "path={$ns['header']['request']['path'][0]}";
                }
                if (!empty($ns['header']['request']['headers']['Host'][0])) {
                    $config[] = "host={$ns['header']['request']['headers']['Host'][0]}";
                }
            } else {
                $config[] = 'transport=tcp';
            }
        } elseif ($network === 'ws') {
            $config[] = 'transport=ws';
            if (!empty($ns['path'])) {
                $config[] = "path={$ns['path']}";
            }
            $host = $ns['headers']['Host'] ?? ($ns['host'] ?? '');
            if ($host !== '') {
                $config[] = "host={$host}";
            }
        }

        if (ServerNormalizer::tlsMode($server) === 1) {
            $config[] = 'over-tls=true';
            $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $config[] = "tls-name={$sni}";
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
            "{$name}=VLESS",
            "{$server['host']}",
            "{$server['port']}",
            "\"{$uuid}\"",
        ];

        switch ($network) {
            case 'tcp':
            case 'raw':
            case '':
                if (($ns['header']['type'] ?? '') === 'http') {
                    $config[] = 'transport=http';
                    if (!empty($ns['header']['request']['path'][0])) {
                        $config[] = "path={$ns['header']['request']['path'][0]}";
                    }
                    if (!empty($ns['header']['request']['headers']['Host'][0])) {
                        $config[] = "host={$ns['header']['request']['headers']['Host'][0]}";
                    }
                } else {
                    $config[] = 'transport=tcp';
                }
                break;
            case 'ws':
                $config[] = 'transport=ws';
                if (!empty($ns['path'])) {
                    $config[] = "path={$ns['path']}";
                }
                $host = $ns['headers']['Host'] ?? ($ns['host'] ?? '');
                if ($host !== '') {
                    $config[] = "host={$host}";
                }
                break;
            case 'grpc':
                $config[] = 'transport=grpc';
                if (!empty($ns['serviceName'])) {
                    $config[] = "service-name={$ns['serviceName']}";
                }
                break;
            case 'xhttp':
                $config[] = 'transport=xhttp';
                if (!empty($ns['path'])) {
                    $config[] = "path={$ns['path']}";
                }
                $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
                if ($host !== '') {
                    $config[] = "host={$host}";
                }
                if (!empty($ns['mode'])) {
                    $config[] = "mode={$ns['mode']}";
                }
                break;
        }

        if (!empty($server['flow'])) {
            $config[] = "flow={$server['flow']}";
        }

        $encryption = ServerNormalizer::vlessEncryptionString($server);
        if ($encryption !== null) {
            $config[] = "encryption=\"{$encryption}\"";
        }

        if ($tlsMode === 2) {
            $pbk = ServerNormalizer::publicKey($server);
            if ($pbk !== '') {
                $config[] = "public-key=\"{$pbk}\"";
            }
            $sid = ServerNormalizer::shortId($server);
            if ($sid !== '') {
                $config[] = "short-id={$sid}";
            }
            $config[] = 'over-tls=true';
            if ($sni !== '') {
                $config[] = "sni={$sni}";
            }
            $config[] = 'tls-profile=' . ServerNormalizer::fingerprint($server, 'chrome');
        } elseif ($tlsMode === 1) {
            $config[] = 'over-tls=true';
            if ($sni !== '') {
                $config[] = "sni={$sni}";
            }
            $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
        }

        $config[] = 'fast-open=false';
        $config[] = 'udp=true';

        return implode(',', $config) . "\r\n";
    }

    public static function buildTrojan($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $ns = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';
        $sni = ServerNormalizer::serverName($server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=trojan",
            "{$server['host']}",
            "{$server['port']}",
            "\"{$password}\"",
        ];
        if ($sni !== '') {
            $config[] = "tls-name={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');

        switch ($network) {
            case 'ws':
                $config[] = 'transport=ws';
                if (!empty($ns['path'])) {
                    $config[] = "path={$ns['path']}";
                }
                $host = $ns['headers']['Host'] ?? ($ns['host'] ?? '');
                if ($host !== '') {
                    $config[] = "host={$host}";
                }
                break;
            case 'grpc':
                $config[] = 'transport=grpc';
                if (!empty($ns['serviceName'])) {
                    $config[] = "service-name={$ns['serviceName']}";
                }
                break;
            case 'xhttp':
                $config[] = 'transport=xhttp';
                if (!empty($ns['path'])) {
                    $config[] = "path={$ns['path']}";
                }
                $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
                if ($host !== '') {
                    $config[] = "host={$host}";
                }
                if (!empty($ns['mode'])) {
                    $config[] = "mode={$ns['mode']}";
                }
                break;
        }

        $config[] = 'fast-open=false';
        $config[] = 'udp=true';

        return implode(',', $config) . "\r\n";
    }

    public static function buildHysteria($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $firstPort = ServerNormalizer::firstPort($server);
        $sni = ServerNormalizer::serverName($server);
        $alpn = ServerNormalizer::alpn($server, ['h3']);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=Hysteria2",
            "{$server['host']}",
            "{$firstPort}",
            "\"{$password}\"",
        ];

        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'alpn="' . $alpn[0] . '"';

        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $escapedObfsPwd = str_replace('"', '\\"', (string)$server['obfs_password']);
            $config[] = "salamander-password=\"{$escapedObfsPwd}\"";
        }

        $hopping = ServerNormalizer::portHoppingRange($server);
        if ($hopping !== null) {
            $ports = ServerNormalizer::singboxServerPorts($hopping);
            if (!empty($ports)) {
                $config[] = 'server-ports="' . implode(',', $ports) . '"';
                $hopInterval = ServerNormalizer::hopIntervalSeconds($server, 30);
                $config[] = "hop-interval={$hopInterval}";
            }
        }

        // Server up_mbps -> client download-bandwidth; server down_mbps -> client upload-bandwidth.
        $downMbps = (int)($server['up_mbps'] ?? 0);
        if ($downMbps > 0) {
            $config[] = "download-bandwidth={$downMbps}";
        }
        $upMbps = (int)($server['down_mbps'] ?? 0);
        if ($upMbps > 0) {
            $config[] = "upload-bandwidth={$upMbps}";
        }

        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
        $config[] = 'fast-open=true';
        $config[] = 'udp=true';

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
            "{$name}=TUIC",
            "{$server['host']}",
            "{$firstPort}",
            "uuid=\"{$uuid}\"",
            "password=\"{$uuid}\"",
        ];
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'alpn="' . $alpn[0] . '"';
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
        $config[] = 'udp=true';

        return implode(',', $config) . "\r\n";
    }

    public static function buildAnytls($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $sni = ServerNormalizer::serverName($server);
        $name = ServerNormalizer::sanitizeIniName((string)($server['name'] ?? 'Node'));

        $config = [
            "{$name}=AnyTLS",
            "{$server['host']}",
            "{$server['port']}",
            "\"{$password}\"",
        ];
        if ($sni !== '') {
            $config[] = "sni={$sni}";
        }
        $config[] = 'skip-cert-verify=' . (ServerNormalizer::allowInsecure($server) ? 'true' : 'false');
        $config[] = 'tls-profile=' . ServerNormalizer::fingerprint($server, 'chrome');
        $config[] = 'udp=true';

        return implode(',', $config) . "\r\n";
    }
}
