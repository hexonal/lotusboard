<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use App\Utils\Helper;

class SagerNet
{
    public $flag = 'sagernet';
    private $servers;
    private $user;

    public function __construct($user, $servers)
    {
        $this->user = $user;
        $this->servers = $servers;
    }

    public function handle()
    {
        $appName = config('v2board.app_name', 'V2Board');
        $uri = '';

        foreach ($this->servers as $rawServer) {
            $server = ServerNormalizer::normalize($rawServer);
            // Filter Hysteria v1 only (allow Hysteria v2 / hysteria2) and unsupported XMC finalmask
            if (($server['type'] ?? '') === 'hysteria' && (int)($server['version'] ?? 1) !== 2) {
                continue;
            }
            if (ServerNormalizer::isXmc($server)) {
                continue;
            }
            $uri .= Helper::buildUri($this->user['uuid'], $server, ['include_finalmask' => false]);
        }

        return ServerNormalizer::makeResponse(
            base64_encode($uri),
            'text/plain; charset=utf-8',
            $this->user,
            $appName
        );
    }
}
