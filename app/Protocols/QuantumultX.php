<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;

class QuantumultX
{
    public $flag = 'quantumult%20x';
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

        // Quantumult X does not support gRPC, HTTPUpgrade, XHTTP
        if (in_array($network, ['grpc', 'httpupgrade', 'xhttp'], true)) {
            return false;
        }
        // Quantumult X does not natively support Hysteria2 / TUIC
        if (!in_array($type, ['shadowsocks', 'vmess', 'vless', 'trojan', 'anytls'], true)) {
            return false;
        }
        // Quantumult X does not support VLESS encryption
        if ($type === 'vless' && ServerNormalizer::hasVlessEncryption($server)) {
            return false;
        }
        if ($type === 'trojan' && ServerNormalizer::isReality($server)) {
            return false;
        }
        if (ServerNormalizer::isReality($server) && ServerNormalizer::hasMldsa65Verify($server)) {
            return false;
        }

        return true;
    }

    public function handle()
    {
        $servers = $this->servers;
        $user = $this->user;
        $appName = config('v2board.app_name', 'V2Board');
        $uri = '';
        $uuid = $user['uuid'] ?? '';

        foreach ($servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!self::isSupported($item)) {
                continue;
            }

            switch ($item['type']) {
                case 'shadowsocks':
                    $uri .= self::buildShadowsocks($uuid, $item);
                    break;
                case 'vmess':
                    $uri .= self::buildVmess($uuid, $item);
                    break;
                case 'vless':
                    $uri .= self::buildVless($uuid, $item);
                    break;
                case 'trojan':
                    $uri .= self::buildTrojan($uuid, $item);
                    break;
                case 'anytls':
                    $uri .= self::buildAnytls($uuid, $item);
                    break;
            }
        }

        return ServerNormalizer::makeResponse(base64_encode($uri), 'text/plain; charset=utf-8', $user, $appName);
    }

    public static function buildShadowsocks($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $password = ServerNormalizer::ss2022Password((string)$password, $server);

        $config = [
            "shadowsocks={$server['host']}:{$server['port']}",
            "method={$server['cipher']}",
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

        $config[] = 'fast-open=false';
        $config[] = 'udp-relay=true';
        $config[] = "tag={$server['name']}";

        return implode(',', array_filter($config)) . "\r\n";
    }

    public static function buildVmess($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $netSettings = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';
        $isTls = ServerNormalizer::tlsMode($server) >= 1;

        $method = 'chacha20-poly1305';
        if ($network === 'ws' && !empty($netSettings['security']) && $netSettings['security'] !== 'auto') {
            $method = $netSettings['security'];
        }

        $config = [
            "vmess={$server['host']}:{$server['port']}",
            "method={$method}",
            "password={$uuid}",
            'fast-open=true',
            'udp-relay=true',
            "tag={$server['name']}",
        ];

        if ($isTls) {
            $config[] = 'tls13=true';
            if (ServerNormalizer::allowInsecure($server)) {
                $config[] = 'tls-verification=false';
            }
        }

        if ($network === 'ws') {
            $config[] = $isTls ? 'obfs=wss' : 'obfs=ws';
        } elseif ($network === 'tcp' || $network === '') {
            if ($isTls) {
                $config[] = 'obfs=over-tls';
            } elseif (($netSettings['header']['type'] ?? '') === 'http') {
                $config[] = 'obfs=http';
            }
        }

        $host = null;
        $path = null;
        if (($network === 'tcp' || $network === '') && ($netSettings['header']['type'] ?? '') === 'http') {
            $host = $netSettings['header']['request']['headers']['Host'][0] ?? null;
            $path = $netSettings['header']['request']['path'][0] ?? null;
        } elseif ($network === 'ws') {
            $host = $netSettings['headers']['Host'] ?? null;
            $path = $netSettings['path'] ?? null;
        }

        $sni = ServerNormalizer::serverName($server);
        if (empty($host) && $sni !== '') {
            $host = $sni;
        }

        if ($host) {
            $config[] = "obfs-host={$host}";
        }
        if ($path) {
            $config[] = "obfs-uri={$path}";
        }

        return implode(',', $config) . "\r\n";
    }

    public static function buildVless($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        if (ServerNormalizer::hasVlessEncryption($server)) {
            return '';
        }
        if (ServerNormalizer::isReality($server) && ServerNormalizer::hasMldsa65Verify($server)) {
            return '';
        }

        $netSettings = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';
        $tlsMode = ServerNormalizer::tlsMode($server);
        $isTls = $tlsMode >= 1;

        $config = [
            "vless={$server['host']}:{$server['port']}",
            'method=none',
            "password={$uuid}",
            'udp-relay=true',
            "tag={$server['name']}",
            $tlsMode === 2 ? 'fast-open=false' : 'fast-open=true',
        ];

        if ($isTls) {
            $config[] = 'tls13=true';
            if ($tlsMode !== 2 && ServerNormalizer::allowInsecure($server)) {
                $config[] = 'tls-verification=false';
            }
            if (!empty($server['flow'])) {
                $config[] = "vless-flow={$server['flow']}";
            }
            if ($tlsMode === 2) {
                $pbk = ServerNormalizer::publicKey($server);
                $sid = ServerNormalizer::shortId($server);
                if ($pbk !== '') {
                    $config[] = "reality-base64-pubkey={$pbk}";
                }
                if ($sid !== '') {
                    $config[] = "reality-hex-shortid={$sid}";
                }
            }
        }

        if ($network === 'ws') {
            $config[] = $isTls ? 'obfs=wss' : 'obfs=ws';
        } elseif ($network === 'tcp' || $network === 'raw' || $network === '') {
            if ($isTls) {
                $config[] = 'obfs=over-tls';
            } elseif (($netSettings['header']['type'] ?? '') === 'http') {
                $config[] = 'obfs=http';
            }
        }

        $host = null;
        $path = null;
        if (($network === 'tcp' || $network === 'raw' || $network === '') && ($netSettings['header']['type'] ?? '') === 'http') {
            $host = $netSettings['header']['request']['headers']['Host'][0] ?? null;
            $path = $netSettings['header']['request']['path'][0] ?? null;
        } elseif ($network === 'ws') {
            $host = $netSettings['headers']['Host'] ?? null;
            $path = $netSettings['path'] ?? null;
        }

        $sni = ServerNormalizer::serverName($server);
        if (empty($host) && $sni !== '') {
            $host = $sni;
        }

        if ($host) {
            $config[] = "obfs-host={$host}";
        }
        if ($path) {
            $config[] = "obfs-uri={$path}";
        }

        return implode(',', $config) . "\r\n";
    }

    public static function buildTrojan($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $netSettings = ServerNormalizer::networkSettings($server);
        $network = $server['network'] ?? 'tcp';
        $sni = ServerNormalizer::serverName($server);
        $allowInsecure = ServerNormalizer::allowInsecure($server);

        $config = [
            "trojan={$server['host']}:{$server['port']}",
            "password={$password}",
            'fast-open=true',
            'udp-relay=true',
            "tag={$server['name']}",
        ];

        if ($network === 'tcp' || $network === 'raw' || $network === '') {
            $config[] = 'over-tls=true';
            if ($sni !== '') {
                $config[] = "tls-host={$sni}";
            }
            $config[] = 'tls-verification=' . ($allowInsecure ? 'false' : 'true');
        } elseif ($network === 'ws') {
            $config[] = 'obfs=wss';
            $host = $netSettings['headers']['Host'] ?? null;
            $path = $netSettings['path'] ?? null;
            if (empty($host) && $sni !== '') {
                $host = $sni;
            }
            if ($host) {
                $config[] = "obfs-host={$host}";
            }
            if ($path) {
                $config[] = "obfs-uri={$path}";
            }
            if ($allowInsecure) {
                $config[] = 'tls-verification=false';
            }
        }

        return implode(',', array_filter($config)) . "\r\n";
    }

    // QX 1.7.0+: anytls=host:port, password=pwd, over-tls=true, tls-host=..., [reality-base64-pubkey=..., reality-hex-shortid=...], udp-relay=true, tag=...
    public static function buildAnytls($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $sni = ServerNormalizer::serverName($server);
        $allowInsecure = ServerNormalizer::allowInsecure($server);
        $isReality = ServerNormalizer::isReality($server);

        $config = [
            "anytls={$server['host']}:{$server['port']}",
            "password={$password}",
            'over-tls=true',
        ];
        if ($sni !== '') {
            $config[] = "tls-host={$sni}";
        }
        if ($isReality) {
            $pbk = ServerNormalizer::publicKey($server);
            $sid = ServerNormalizer::shortId($server);
            if ($pbk !== '') {
                $config[] = "reality-base64-pubkey={$pbk}";
            }
            if ($sid !== '') {
                $config[] = "reality-hex-shortid={$sid}";
            }
        } else {
            $config[] = 'tls-verification=' . ($allowInsecure ? 'false' : 'true');
        }
        $config[] = 'udp-relay=true';
        $config[] = "tag={$server['name']}";

        return implode(',', array_filter($config)) . "\r\n";
    }
}
