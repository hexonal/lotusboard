<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use Symfony\Component\Yaml\Yaml;

class Clash
{
    public $flag = 'clash';
    private $servers;
    private $user;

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
        $defaultConfig = base_path() . '/resources/rules/default.clash.yaml';
        $customConfig = base_path() . '/resources/rules/custom.clash.yaml';
        if (file_exists($customConfig)) {
            $config = Yaml::parseFile($customConfig);
        } else {
            $config = Yaml::parseFile($defaultConfig);
        }
        $proxy = [];
        $proxies = [];

        foreach ($servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (ServerNormalizer::isXmc($item)) {
                continue;
            }
            $network = (string)($item['network'] ?? 'tcp');
            if (in_array($network, ['httpupgrade', 'xhttp'], true)) {
                continue;
            }
            if (ServerNormalizer::echMode($item) !== null) {
                continue;
            }

            if ($item['type'] === 'shadowsocks'
                && in_array($item['cipher'], [
                    'aes-128-gcm',
                    'aes-192-gcm',
                    'aes-256-gcm',
                    'chacha20-ietf-poly1305',
                ], true)
            ) {
                $proxy[] = self::buildShadowsocks($user['uuid'], $item);
                $proxies[] = $item['name'];
            } elseif ($item['type'] === 'vmess') {
                $proxy[] = self::buildVmess($user['uuid'], $item);
                $proxies[] = $item['name'];
            } elseif ($item['type'] === 'trojan' && !ServerNormalizer::isReality($item)) {
                $proxy[] = self::buildTrojan($user['uuid'], $item);
                $proxies[] = $item['name'];
            }
        }

        $config['proxies'] = array_merge(is_array($config['proxies'] ?? null) ? $config['proxies'] : [], $proxy);
        foreach ($config['proxy-groups'] as $k => $v) {
            if (!is_array($config['proxy-groups'][$k]['proxies'])) $config['proxy-groups'][$k]['proxies'] = [];
            $isFilter = false;
            foreach ($config['proxy-groups'][$k]['proxies'] as $src) {
                foreach ($proxies as $dst) {
                    if (!$this->isRegex($src)) continue;
                    $isFilter = true;
                    $config['proxy-groups'][$k]['proxies'] = array_values(array_diff($config['proxy-groups'][$k]['proxies'], [$src]));
                    if ($this->isMatch($src, $dst)) {
                        array_push($config['proxy-groups'][$k]['proxies'], $dst);
                    }
                }
                if ($isFilter) continue;
            }
            if ($isFilter) continue;
            $config['proxy-groups'][$k]['proxies'] = array_merge($config['proxy-groups'][$k]['proxies'], $proxies);
        }

        $config['proxy-groups'] = array_filter($config['proxy-groups'], function ($group) {
            return !empty($group['proxies']);
        });
        $config['proxy-groups'] = array_values($config['proxy-groups']);

        $yaml = Yaml::dump($config, 2, 4, Yaml::DUMP_EMPTY_ARRAY_AS_SEQUENCE);
        $yaml = str_replace('$app_name', $appName, $yaml);

        $extraHeaders = [
            'Content-Disposition' => "attachment;filename*=UTF-8''" . rawurlencode($appName),
        ];
        $appUrl = (string)config('v2board.app_url', '');
        if ($appUrl !== '') {
            $extraHeaders['profile-web-page-url'] = $appUrl;
        }
        return ServerNormalizer::makeResponse($yaml, 'text/yaml', $user, $appName, $extraHeaders);
    }

    public static function buildShadowsocks($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'name' => $server['name'],
            'type' => 'ss',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'cipher' => $server['cipher'],
            'password' => $uuid,
            'udp' => true,
        ];
        $httpObfs = ServerNormalizer::ssHttpObfs($server);
        if ($httpObfs !== null) {
            $array['plugin'] = 'obfs';
            $pluginOpts = ['mode' => 'http'];
            if ($httpObfs['host'] !== '') {
                $pluginOpts['host'] = $httpObfs['host'];
            }
            $array['plugin-opts'] = $pluginOpts;
        }
        return $array;
    }

    public static function buildVmess($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'name' => $server['name'],
            'type' => 'vmess',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'uuid' => $uuid,
            'alterId' => 0,
            'cipher' => 'auto',
            'udp' => true,
        ];

        if (ServerNormalizer::tlsMode($server) > 0) {
            $array['tls'] = true;
            $array['skip-cert-verify'] = ServerNormalizer::allowInsecure($server);
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $array['servername'] = $sni;
            }
        }

        $network = (string)($server['network'] ?? 'tcp');
        $ns = $server['network_settings'];

        if ($network === 'tcp') {
            if (($ns['header']['type'] ?? '') === 'http') {
                $array['network'] = 'http';
                if (isset($ns['header']['request']['headers']['Host'])) {
                    $array['http-opts']['headers']['Host'] = $ns['header']['request']['headers']['Host'];
                }
                if (isset($ns['header']['request']['path'])) {
                    $array['http-opts']['path'] = $ns['header']['request']['path'];
                }
            }
        } elseif ($network === 'ws') {
            $array['network'] = 'ws';
            $wsOpts = [
                'max-early-data' => 2048,
                'early-data-header-name' => 'Sec-WebSocket-Protocol',
            ];
            if (!empty($ns['path'])) {
                $wsOpts['path'] = $ns['path'];
            }
            if (!empty($ns['headers']['Host'])) {
                $wsOpts['headers'] = ['Host' => $ns['headers']['Host']];
            }
            if (isset($ns['security'])) {
                $array['cipher'] = $ns['security'];
            }
            $array['ws-opts'] = $wsOpts;
        } elseif ($network === 'grpc') {
            $array['network'] = 'grpc';
            $array['grpc-opts'] = [];
            if (isset($ns['serviceName'])) {
                $array['grpc-opts']['grpc-service-name'] = $ns['serviceName'];
            }
        }

        return $array;
    }

    public static function buildTrojan($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'name' => $server['name'],
            'type' => 'trojan',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'udp' => true,
        ];
        $network = (string)($server['network'] ?? 'tcp');
        $ns = $server['network_settings'];
        if ($network === 'grpc') {
            $array['network'] = 'grpc';
            if (isset($ns['serviceName'])) {
                $array['grpc-opts']['grpc-service-name'] = $ns['serviceName'];
            }
        } elseif ($network === 'ws') {
            $array['network'] = 'ws';
            if (isset($ns['path'])) {
                $array['ws-opts']['path'] = $ns['path'];
            }
            if (isset($ns['headers']['Host'])) {
                $array['ws-opts']['headers']['Host'] = $ns['headers']['Host'];
            }
        }
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $array['sni'] = $sni;
        }
        $array['skip-cert-verify'] = ServerNormalizer::allowInsecure($server);
        return $array;
    }

    private function isMatch($exp, $str)
    {
        return @preg_match($exp, $str);
    }

    private function isRegex($exp)
    {
        return @preg_match($exp, '') !== false;
    }
}
