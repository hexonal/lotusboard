<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use App\Utils\Helper;

class Passwall
{
    public $flag = 'passwall';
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

        foreach ($this->servers as $server) {
            $uri .= Helper::buildUri($this->user['uuid'], $server, ['include_finalmask' => true]);
        }

        return ServerNormalizer::makeResponse(
            base64_encode($uri),
            'text/plain; charset=utf-8',
            $this->user,
            $appName
        );
    }
}
