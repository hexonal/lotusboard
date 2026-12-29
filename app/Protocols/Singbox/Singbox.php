<?php

namespace App\Protocols\Singbox;

use App\Protocols\Support\ServerNormalizer;

class Singbox
{
    public $flag = 'sing';
    private $servers;
    private $user;
    private $config;
    private $version;

    public function __construct($user, $servers, ?array $options = null)
    {
        $this->user = $user;
        $this->servers = $servers;
        $this->version = (string)($options['version'] ?? '1.12.0');
    }

    public function handle()
    {
        $appName = config('v2board.app_name', 'V2Board');
        $this->config = $this->loadConfig();
        $proxies = $this->buildProxies();
        $outbounds = $this->addProxies($proxies);
        $this->config['outbounds'] = $outbounds;
        $this->applyRulesetMirror();
        $this->applyVersionCompatibility();

        return ServerNormalizer::makeResponse(
            json_encode($this->config, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'application/json',
            $this->user,
            $appName,
            ['Content-Disposition' => 'attachment; filename="' . $appName . '"']
        );
    }

    public static function isSupported(array $server): bool
    {
        $server = ServerNormalizer::normalize($server);
        if (ServerNormalizer::isXmc($server)) {
            return false;
        }
        // Upstream sing-box 1.12~1.14 does not support Xray XHTTP
        if (($server['network'] ?? null) === 'xhttp') {
            return false;
        }
        // Upstream sing-box vless outbound does not support VLESS Encryption (mlkem768x25519plus)
        if (($server['type'] ?? '') === 'vless' && ServerNormalizer::hasVlessEncryption($server)) {
            return false;
        }
        // AnyTLS does not support REALITY
        if (($server['type'] ?? '') === 'anytls' && ServerNormalizer::isReality($server)) {
            return false;
        }
        // Upstream sing-box does not support REALITY ML-DSA-65 verification
        if (ServerNormalizer::isReality($server) && ServerNormalizer::hasMldsa65Verify($server)) {
            return false;
        }
        return true;
    }

    protected function loadConfig()
    {
        $defaultConfig = base_path('resources/rules/default.sing-box.json');
        $customConfig = base_path('resources/rules/custom.sing-box.json');
        $jsonData = file_exists($customConfig) ? file_get_contents($customConfig) : file_get_contents($defaultConfig);

        return json_decode($jsonData, true);
    }

    /**
     * When `v2board.singbox_ruleset_base_url` is configured (e.g. a dedicated R2 mirror
     * hosting compiled `.srs` rule-sets), rewrite remote `.srs` URLs to that mirror base.
     */
    protected function applyRulesetMirror(): void
    {
        if (!function_exists('config')) {
            return;
        }
        $baseUrl = rtrim(trim((string)config('v2board.singbox_ruleset_base_url', '')), '/');
        if ($baseUrl === '' || !isset($this->config['route']['rule_set']) || !is_array($this->config['route']['rule_set'])) {
            return;
        }
        foreach ($this->config['route']['rule_set'] as &$ruleSet) {
            if (!is_array($ruleSet) || ($ruleSet['type'] ?? '') !== 'remote' || empty($ruleSet['url'])) {
                continue;
            }
            $path = parse_url((string)$ruleSet['url'], PHP_URL_PATH);
            $filename = is_string($path) ? basename($path) : '';
            if ($filename !== '' && substr($filename, -4) === '.srs') {
                $ruleSet['url'] = $baseUrl . '/' . $filename;
            }
        }
        unset($ruleSet);
    }

    protected function applyVersionCompatibility(): void
    {
        if (version_compare($this->version, '1.14.0', '<')) {
            return;
        }

        // sing-box 1.14.0 deprecates cache_file.store_rdrc in favor of store_dns
        if (isset($this->config['experimental']['cache_file']) && is_array($this->config['experimental']['cache_file'])) {
            if (!empty($this->config['experimental']['cache_file']['store_rdrc'])) {
                unset($this->config['experimental']['cache_file']['store_rdrc']);
                $this->config['experimental']['cache_file']['store_dns'] = true;
            }
        }

        // sing-box 1.14.0 deprecates rule_set[].download_detour (removed in 1.16) in favor of http_clients
        if (!isset($this->config['route']['rule_set']) || !is_array($this->config['route']['rule_set'])) {
            return;
        }

        $clientsByDetour = [];
        $httpClients = is_array($this->config['http_clients'] ?? null) ? $this->config['http_clients'] : [];
        foreach ($httpClients as $hc) {
            if (!empty($hc['detour']) && !empty($hc['tag'])) {
                $clientsByDetour[$hc['detour']] = $hc['tag'];
            }
        }

        $defaultClientTag = null;
        foreach ($this->config['route']['rule_set'] as &$ruleSet) {
            if (!is_array($ruleSet) || empty($ruleSet['download_detour'])) {
                continue;
            }
            $detour = (string)$ruleSet['download_detour'];
            if (!isset($clientsByDetour[$detour])) {
                $tag = empty($clientsByDetour) ? 'proxy-client' : ('http-client-' . (count($clientsByDetour) + 1));
                $clientsByDetour[$detour] = $tag;
                $httpClients[] = [
                    'tag' => $tag,
                    'detour' => $detour,
                ];
            }
            $tag = $clientsByDetour[$detour];
            if ($defaultClientTag === null) {
                $defaultClientTag = $tag;
            }
            unset($ruleSet['download_detour']);
            $ruleSet['http_client'] = $tag;
        }
        unset($ruleSet);

        if (!empty($httpClients)) {
            $this->config['http_clients'] = $httpClients;
        }
        if ($defaultClientTag !== null && empty($this->config['route']['default_http_client'])) {
            $this->config['route']['default_http_client'] = $defaultClientTag;
        }
    }

    protected function buildProxies()
    {
        $proxies = [];

        foreach ($this->servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!self::isSupported($item)) {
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
                case 'anytls':
                    $proxies[] = $this->buildAnyTLS($this->user['uuid'], $item);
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
                    $outbound['outbounds'][] = 'DIRECT';
                }
            }
        }
        unset($outbound);
        return array_merge($this->config['outbounds'], $proxies);
    }

    protected function buildEchConfig(array $server): ?array
    {
        $mode = ServerNormalizer::echMode($server);
        if ($mode === 'cloudflare') {
            // query_server_name was introduced in sing-box 1.13.0
            if (version_compare($this->version, '1.13.0', '>=')) {
                return [
                    'enabled' => true,
                    'query_server_name' => 'cloudflare-ech.com',
                ];
            }
            return null;
        }
        if ($mode === 'custom') {
            $pem = ServerNormalizer::echConfigPemLines($server);
            if ($pem !== null) {
                return [
                    'enabled' => true,
                    'config' => $pem,
                ];
            }
        }
        return null;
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
            'domain_resolver' => 'local',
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
        if (ServerNormalizer::udpOverTcp($server)) {
            $array['udp_over_tcp'] = [
                'enabled' => true,
                'version' => 2,
            ];
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tcp_fast_open'] = $tfo;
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
            'domain_resolver' => 'local',
        ];

        if (ServerNormalizer::tlsMode($server) > 0) {
            $tlsConfig = [
                'enabled' => true,
                'insecure' => ServerNormalizer::allowInsecure($server),
                'server_name' => ServerNormalizer::serverName($server),
            ];
            $ech = $this->buildEchConfig($server);
            if ($ech !== null) {
                $tlsConfig['ech'] = $ech;
            } else {
                $tlsConfig['utls'] = [
                    'enabled' => true,
                    'fingerprint' => ServerNormalizer::fingerprint($server, 'chrome'),
                ];
            }
            $array['tls'] = $tlsConfig;
        }

        $transport = $this->buildTransport($server);
        if ($transport !== null) {
            $array['transport'] = $transport;
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tcp_fast_open'] = $tfo;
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
            'domain_resolver' => 'local',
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
            ];
            if ($tlsMode === 2) {
                $tlsConfig['reality'] = [
                    'enabled' => true,
                    'public_key' => ServerNormalizer::publicKey($server),
                    'short_id' => ServerNormalizer::shortId($server),
                ];
                $tlsConfig['utls'] = [
                    'enabled' => true,
                    'fingerprint' => ServerNormalizer::fingerprint($server, 'chrome'),
                ];
            } else {
                $tlsConfig['insecure'] = ServerNormalizer::allowInsecure($server);
                $ech = $this->buildEchConfig($server);
                if ($ech !== null) {
                    $tlsConfig['ech'] = $ech;
                } else {
                    $tlsConfig['utls'] = [
                        'enabled' => true,
                        'fingerprint' => ServerNormalizer::fingerprint($server, 'chrome'),
                    ];
                }
            }
            $alpn = ServerNormalizer::alpn($server);
            if (!empty($alpn)) {
                $tlsConfig['alpn'] = $alpn;
            }
            $array['tls'] = $tlsConfig;
        }

        $transport = $this->buildTransport($server);
        if ($transport !== null) {
            $array['transport'] = $transport;
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tcp_fast_open'] = $tfo;
        }

        return $array;
    }

    protected function buildTrojan($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $tlsConfig = [
            'enabled' => true,
            'insecure' => ServerNormalizer::allowInsecure($server),
            'server_name' => ServerNormalizer::serverName($server),
        ];
        $ech = $this->buildEchConfig($server);
        if ($ech !== null) {
            $tlsConfig['ech'] = $ech;
        } else {
            $tlsConfig['utls'] = [
                'enabled' => true,
                'fingerprint' => ServerNormalizer::fingerprint($server, 'chrome'),
            ];
        }
        $alpn = ServerNormalizer::alpn($server);
        if (!empty($alpn)) {
            $tlsConfig['alpn'] = $alpn;
        }

        $array = [
            'tag' => $server['name'],
            'type' => 'trojan',
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'domain_resolver' => 'local',
            'tls' => $tlsConfig,
        ];

        $transport = $this->buildTransport($server);
        if ($transport !== null) {
            $array['transport'] = $transport;
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tcp_fast_open'] = $tfo;
        }

        return $array;
    }

    protected function buildTuic($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $tlsConfig = [
            'enabled' => true,
            'insecure' => ServerNormalizer::allowInsecure($server),
            'alpn' => ServerNormalizer::alpn($server, ['h3']),
            'disable_sni' => !empty($server['disable_sni']),
            'server_name' => ServerNormalizer::serverName($server),
        ];
        $ech = $this->buildEchConfig($server);
        if ($ech !== null) {
            $tlsConfig['ech'] = $ech;
        }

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
            'heartbeat' => '10s',
            'domain_resolver' => 'local',
            'tls' => $tlsConfig,
        ];
    }

    protected function buildAnyTLS($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        // AnyTLSOutboundOptions in sing-box does NOT support transport or tls.reality
        $tlsConfig = [
            'enabled' => true,
            'insecure' => ServerNormalizer::allowInsecure($server),
            'alpn' => ServerNormalizer::alpn($server, ['h2', 'http/1.1']),
            'server_name' => ServerNormalizer::serverName($server),
        ];
        $ech = $this->buildEchConfig($server);
        if ($ech !== null) {
            $tlsConfig['ech'] = $ech;
        } else {
            $tlsConfig['utls'] = [
                'enabled' => true,
                'fingerprint' => ServerNormalizer::fingerprint($server, 'chrome'),
            ];
        }

        $session = ServerNormalizer::anytlsSessionConfig($server);
        $array = [
            'tag' => $server['name'],
            'type' => 'anytls',
            'server' => $server['host'],
            'server_port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'idle_session_check_interval' => $session['idle_session_check_interval'] . 's',
            'idle_session_timeout' => $session['idle_session_timeout'] . 's',
            'min_idle_session' => $session['min_idle_session'],
            'domain_resolver' => 'local',
            'tls' => $tlsConfig,
        ];
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tcp_fast_open'] = $tfo;
        }
        return $array;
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
            'domain_resolver' => 'local',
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

        $hopping = ServerNormalizer::portHoppingRange($server);
        if ($hopping !== null) {
            $array['server_ports'] = ServerNormalizer::singboxServerPorts($hopping);
        } else {
            $array['server_port'] = ServerNormalizer::firstPort($server);
        }

        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $array['obfs'] = $server['obfs_password'];
        }

        return $array;
    }

    protected function buildHysteria2($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $tlsConfig = [
            'enabled' => true,
            'insecure' => ServerNormalizer::allowInsecure($server),
            'server_name' => ServerNormalizer::serverName($server),
        ];
        $ech = $this->buildEchConfig($server);
        if ($ech !== null) {
            $tlsConfig['ech'] = $ech;
        }

        $array = [
            'tag' => $server['name'],
            'type' => 'hysteria2',
            'server' => $server['host'],
            'domain_resolver' => 'local',
            'password' => $password,
            'tls' => $tlsConfig,
        ];

        $hopping = ServerNormalizer::portHoppingRange($server);
        if ($hopping !== null) {
            $array['server_ports'] = ServerNormalizer::singboxServerPorts($hopping);
            $array['hop_interval'] = ServerNormalizer::hopIntervalSeconds($server, 30) . 's';
        } else {
            $array['server_port'] = ServerNormalizer::firstPort($server);
        }

        if (version_compare($this->version, '1.14.0', '>=')) {
            $bbrProfile = ServerNormalizer::bbrProfile($server);
            if ($bbrProfile !== null) {
                $array['bbr_profile'] = $bbrProfile;
            }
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
