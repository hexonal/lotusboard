<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;

class Shadowsocks
{
    public $flag = 'shadowsocks';
    private $servers;
    private $user;

    private const SUPPORTED_CIPHERS = [
        'aes-128-gcm',
        'aes-256-gcm',
        'aes-192-gcm',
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

    public function handle()
    {
        $servers = $this->servers;
        $user = $this->user;
        $appName = config('v2board.app_name', 'V2Board');

        $configs = [];
        $bytesUsed = (int)($user['u'] ?? 0) + (int)($user['d'] ?? 0);
        $bytesRemaining = max(0, (int)($user['transfer_enable'] ?? 0) - $bytesUsed);

        foreach ($servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (ServerNormalizer::isXmc($item)) {
                continue;
            }
            if (($item['type'] ?? '') === 'shadowsocks'
                && in_array($item['cipher'] ?? '', self::SUPPORTED_CIPHERS, true)
            ) {
                $configs[] = self::SIP008($item, $user);
            }
        }

        $subs = [
            'version' => 1,
            'bytes_used' => $bytesUsed,
            'bytes_remaining' => $bytesRemaining,
            'servers' => $configs,
        ];

        return ServerNormalizer::makeResponse(
            json_encode($subs, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT),
            'application/json',
            $user,
            $appName
        );
    }

    public static function SIP008($server, $user)
    {
        $server = ServerNormalizer::normalize($server);
        $password = ServerNormalizer::ss2022Password((string)$user['uuid'], $server);

        $config = [
            'id' => (string)($server['id'] ?? ''),
            'remarks' => $server['name'],
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'method' => $server['cipher'],
        ];

        $obfs = ServerNormalizer::ssHttpObfs($server);
        if ($obfs !== null) {
            $opts = ['obfs=http'];
            if ($obfs['host'] !== '') {
                $opts[] = 'obfs-host=' . $obfs['host'];
            }
            if ($obfs['path'] !== '') {
                $opts[] = 'path=' . $obfs['path'];
            }
            $config['plugin'] = 'obfs-local';
            $config['plugin_opts'] = implode(';', $opts);
        }

        return $config;
    }
}
