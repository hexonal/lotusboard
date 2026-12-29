<?php

namespace App\Protocols\Singbox;

use App\Protocols\Support\ServerNormalizer;

class SingboxOld
{
    public $flag = 'sing';
    private $servers;
    private $user;
    private $config;

    public function __construct($user, $servers, ?array $options = null)
    {
        $this->user = $user;
        $this->servers = $servers;
    }

    public function handle()
    {
        $appName = config('v2board.app_name', 'V2Board');
        $this->config = $this->loadConfig();
        $proxies = $this->buildProxies();
        $outbounds = $this->addProxies($proxies);
        $this->config['outbounds'] = $outbounds;

        return ServerNormalizer::makeResponse(
            json_encode($this->config, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'application/json',
            $this->user,
            $appName,
            ['Content-Disposition' => 'attachment; filename="' . $appName . '"']
        );
    }

    protected function loadConfig()
    {
        $defaultConfig = base_path('resources/rules/default.sing-box.old.json');
        $customConfig = base_path('resources/rules/custom.sing-box.old.json');
        $jsonData = file_exists($customConfig) ? file_get_contents($customConfig) : file_get_contents($defaultConfig);

        return json_decode($jsonData, true);
    }

    protected function buildProxies()
    {
        $proxies = [];

        foreach ($this->servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!Singbox::isSupported($item)) {
                continue;
            }
            switch ($item['type']) {
                case 'shadowsocks':
                    $proxies[] = $this->buildShadowsocks($this->user['uuid'], $item);
                    break;
                case 'trojan':
                    $proxies[] = $this->buildTrojan($this->user['uuid'], $item);
                    break;
                case 'vmess':
                    $proxies[] = $this->buildVmess($this->user['uuid'], $item);
                    break;
                case 'vless':
                    $proxies[] = $this->buildVless($this->user['uuid'], $item);
                    break;
                case 'tuic':
                    $proxies[] = $this->buildTuic($this->user['uuid'], $item);
                    break;
                case 'hysteria':
                    $proxies[] = $this->buildHysteria($this->user['uuid'], $item, $this->user);
                    break;
                case 'hysteria2':
                    $proxies[] = $this->buildHysteria2($this->user['uuid'], $item);
                    break;
            }
        }

        return $proxies;
    }

    protected function addProxies($proxies)
    {
        $tags = array_column($proxies, 'tag');
        foreach ($this->config['outbounds'] as &$outbound) {
            if (($outbound['type'] === 'selector' && $outbound['tag'] === '节点选择')
                || ($outbound['type'] === 'urltest' && $outbound['tag'] === '自动选择')
                || ($outbound['type'] === 'selector' && strpos($outbound['tag'], '#') === 0)
            ) {
                if (!empty($tags)) {
                    array_push($outbound['outbounds'], ...$tags);
                } elseif (empty($outbound['outbounds'])) {
                    $outbound['outbounds'][] = 'direct';
                }
            }
        }
        unset($outbound);
        return array_merge($this->config['outbounds'], $proxies);
    }

    protected function buildTransport(array $server): ?array
    {
        $network = (string)($server['network'] ?? 'tcp');
        $ns = $server['network_settings'];

        if ($network === 'tcp') {
            if (($ns['header']['type'] ?? '') === 'http') {
                $t = ['type' => 'http'];
                if (isset($ns['header']['request']['headers']['Host'])) {
                    $t['host'] = $ns['header']['request']['headers']['Host'];
                }
                if (isset($ns['header']['request']['path'][0])) {
                    $t['path'] = $ns['header']['request']['path'][0];
                }
                return $t;
            }
            return null;
        }
        if ($network === 'ws') {
            $t = [
                'type' => 'ws',
                'path' => !empty($ns['path']) ? $ns['path'] : '/',
                'max_early_data' => 2048,
                'early_data_header_name' => 'Sec-WebSocket-Protocol',
            ];
            if (!empty($ns['headers']['Host'])) {
                $t['headers'] = ['Host' => [$ns['headers']['Host']]];
            }
            return $t;
        }
        if ($network === 'httpupgrade') {
            $t = [
                'type' => 'httpupgrade',
                'path' => !empty($ns['path']) ? $ns['path'] : '/',
            ];
            $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
            if ($host !== '') {
                $t['host'] = $host;
            }
            return $t;
        }
        if ($network === 'grpc') {
            $t = ['type' => 'grpc'];
            if (isset($ns['serviceName']) && $ns['serviceName'] !== '') {
                $t['service_name'] = $ns['serviceName'];
            }
            return $t;
        }
        return null;
    }

    protected function buildShadowsocks($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'tag' => $server['name'],
            'type' => 'shadowsocks',
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'method' => $server['cipher'],
            'password' => ServerNormalizer::ss2022Password((string)$password, $server),
        ];
        $httpObfs = ServerNormalizer::ssHttpObfs($server);
        if ($httpObfs !== null) {
            $array['plugin'] = 'obfs-local';
            $parts = ['obfs=http'];
            if ($httpObfs['host'] !== '') {
                $parts[] = 'obfs-host=' . $httpObfs['host'];
            }
            if ($httpObfs['path'] !== '') {
                $parts[] = 'path=' . $httpObfs['path'];
            }
            $array['plugin_opts'] = implode(';', $parts);
        }
        return $array;
    }

    protected function buildVmess($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'tag' => $server['name'],
            'type' => 'vmess',
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'uuid' => $uuid,
            'security' => !empty($server['network_settings']['security']) ? $server['network_settings']['security'] : 'auto',
            'alter_id' => 0,
        ];

        if (ServerNormalizer::tlsMode($server) > 0) {
            $array['tls'] = [
                'enabled' => true,
                'insecure' => ServerNormalizer::allowInsecure($server),
                'server_name' => ServerNormalizer::serverName($server),
            ];
        }

        $transport = $this->buildTransport($server);
        if ($transport !== null) {
            $array['transport'] = $transport;
        }

        return $array;
    }

    protected function buildVless($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'type' => 'vless',
            'tag' => $server['name'],
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'uuid' => $password,
            'packet_encoding' => 'xudp',
        ];

        if (!empty($server['flow'])) {
            $array['flow'] = $server['flow'];
        }

        $tlsMode = ServerNormalizer::tlsMode($server);
        if ($tlsMode > 0) {
            $tlsConfig = [
                'enabled' => true,
                'server_name' => ServerNormalizer::serverName($server),
                'utls' => [
                    'enabled' => true,
                    'fingerprint' => ServerNormalizer::fingerprint($server, 'chrome'),
                ],
            ];
            if ($tlsMode === 2) {
                $tlsConfig['reality'] = [
                    'enabled' => true,
                    'public_key' => ServerNormalizer::publicKey($server),
                    'short_id' => ServerNormalizer::shortId($server),
                ];
            } else {
                $tlsConfig['insecure'] = ServerNormalizer::allowInsecure($server);
            }
            $array['tls'] = $tlsConfig;
        }

        $transport = $this->buildTransport($server);
        if ($transport !== null) {
            $array['transport'] = $transport;
        }

        return $array;
    }

    protected function buildTrojan($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'tag' => $server['name'],
            'type' => 'trojan',
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'tls' => [
                'enabled' => true,
                'insecure' => ServerNormalizer::allowInsecure($server),
                'server_name' => ServerNormalizer::serverName($server),
            ],
        ];

        $transport = $this->buildTransport($server);
        if ($transport !== null) {
            $array['transport'] = $transport;
        }

        return $array;
    }

    protected function buildTuic($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        return [
            'tag' => $server['name'],
            'type' => 'tuic',
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'uuid' => $password,
            'password' => $password,
            'congestion_control' => !empty($server['congestion_control']) ? $server['congestion_control'] : 'bbr',
            'udp_relay_mode' => !empty($server['udp_relay_mode']) ? $server['udp_relay_mode'] : 'native',
            'zero_rtt_handshake' => !empty($server['zero_rtt_handshake']),
            'tls' => [
                'enabled' => true,
                'insecure' => ServerNormalizer::allowInsecure($server),
                'alpn' => ServerNormalizer::alpn($server, ['h3']),
                'disable_sni' => !empty($server['disable_sni']),
                'server_name' => ServerNormalizer::serverName($server),
            ],
        ];
    }

    protected function buildHysteria($password, $server, $user)
    {
        $server = ServerNormalizer::normalize($server);
        if ((int)($server['version'] ?? 1) === 2) {
            return $this->buildHysteria2($password, $server);
        }

        $array = [
            'tag' => $server['name'],
            'type' => 'hysteria',
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'auth_str' => $password,
            'up_mbps' => !empty($user['speed_limit']) ? min($server['down_mbps'], $user['speed_limit']) : ($server['down_mbps'] ?? 0),
            'down_mbps' => !empty($user['speed_limit']) ? min($server['up_mbps'], $user['speed_limit']) : ($server['up_mbps'] ?? 0),
            'disable_mtu_discovery' => true,
            'tls' => [
                'enabled' => true,
                'insecure' => ServerNormalizer::allowInsecure($server),
                'server_name' => ServerNormalizer::serverName($server),
            ],
        ];
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $array['obfs'] = $server['obfs_password'];
        }
        return $array;
    }

    protected function buildHysteria2($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'tag' => $server['name'],
            'type' => 'hysteria2',
            'server' => $server['host'],
            'password' => $password,
            'tls' => [
                'enabled' => true,
                'insecure' => ServerNormalizer::allowInsecure($server),
                'server_name' => ServerNormalizer::serverName($server),
            ],
        ];
        $hopping = ServerNormalizer::portHoppingRange($server);
        if ($hopping !== null) {
            $array['server_ports'] = ServerNormalizer::singboxServerPorts($hopping);
            $array['hop_interval'] = ServerNormalizer::hopIntervalSeconds($server, 30) . 's';
        } else {
            $array['server_port'] = ServerNormalizer::firstPort($server);
        }
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $array['obfs'] = [
                'type' => $server['obfs'],
                'password' => $server['obfs_password'],
            ];
        }
        if (!empty($server['down_mbps']) && (int)$server['down_mbps'] > 0) {
            $array['up_mbps'] = (int)$server['down_mbps'];
        }
        if (!empty($server['up_mbps']) && (int)$server['up_mbps'] > 0) {
            $array['down_mbps'] = (int)$server['up_mbps'];
        }
        return $array;
    }
}
