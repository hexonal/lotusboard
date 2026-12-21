<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use Symfony\Component\Yaml\Yaml;

class Stash
{
    public $flag = 'stash';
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
        $defaultConfig = base_path() . '/resources/rules/default.stash.yaml';
        $customConfig = base_path() . '/resources/rules/custom.stash.yaml';
        if (file_exists($customConfig)) {
            $config = Yaml::parseFile($customConfig);
        } else {
            $config = Yaml::parseFile($defaultConfig);
        }
        $proxy = [];
        $proxies = [];

        foreach ($servers as $rawItem) {
            $item = ServerNormalizer::normalize($rawItem);
            if (!self::isSupported($item)) {
                continue;
            }
            $built = null;
            switch ($item['type']) {
                case 'shadowsocks':
                    $built = self::buildShadowsocks($user['uuid'], $item);
                    break;
                case 'vmess':
                    $built = self::buildVmess($user['uuid'], $item);
                    break;
                case 'vless':
                    $built = self::buildVless($user['uuid'], $item);
                    break;
                case 'trojan':
                    $built = self::buildTrojan($user['uuid'], $item);
                    break;
                case 'tuic':
                    $built = self::buildTuic($user['uuid'], $item);
                    break;
                case 'hysteria':
                    $built = self::buildHysteria($user['uuid'], $item);
                    break;
                case 'hysteria2':
                    $built = self::buildHysteria2($user['uuid'], $item);
                    break;
                case 'anytls':
                    $built = self::buildAnyTLS($user['uuid'], $item);
                    break;
            }
            if ($built !== null) {
                $proxy[] = $built;
                $proxies[] = $item['name'];
            }
        }

        $config['proxies'] = array_merge(is_array($config['proxies'] ?? null) ? $config['proxies'] : [], $proxy);
        foreach ($config['proxy-groups'] as $k => $v) {
            if (!is_array($config['proxy-groups'][$k]['proxies'])) continue;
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

        $subsDomain = ServerNormalizer::subscriptionDomain();
        if ($subsDomain !== '' && isset($config['rules']) && is_array($config['rules'])) {
            array_unshift($config['rules'], "DOMAIN,{$subsDomain},DIRECT");
        }

        $yaml = Yaml::dump($config, 2, 4, Yaml::DUMP_EMPTY_ARRAY_AS_SEQUENCE);
        $yaml = str_replace('$app_name', $appName, $yaml);

        return ServerNormalizer::makeResponse($yaml, 'text/yaml', $user, $appName, [
            'Content-Disposition' => "filename*=UTF-8''" . rawurlencode($appName),
        ]);
    }

    public static function isSupported(array $server): bool
    {
        $server = ServerNormalizer::normalize($server);
        if (ServerNormalizer::isXmc($server)) {
            return false;
        }
        if (($server['network'] ?? null) === 'httpupgrade') {
            return false;
        }
        if (($server['type'] ?? '') === 'anytls' && ServerNormalizer::isReality($server)) {
            return false;
        }
        if (ServerNormalizer::isReality($server) && ServerNormalizer::hasMldsa65Verify($server)) {
            return false;
        }
        return true;
    }

    private static function buildEchOpts(array $server): ?array
    {
        $mode = ServerNormalizer::echMode($server);
        if ($mode === 'cloudflare') {
            return [
                'enable' => true,
                'query-server-name' => 'cloudflare-ech.com',
            ];
        }
        if ($mode === 'custom') {
            $b64 = ServerNormalizer::echConfigBase64($server);
            if ($b64 !== null) {
                return [
                    'enable' => true,
                    'config' => $b64,
                ];
            }
        }
        return null;
    }

    public static function buildShadowsocks($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'name' => $server['name'],
            'type' => 'ss',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'cipher' => $server['cipher'],
            'password' => ServerNormalizer::ss2022Password((string)$password, $server),
            'udp' => true,
        ];
        $httpObfs = ServerNormalizer::ssHttpObfs($server);
        if ($httpObfs !== null) {
            $array['plugin'] = 'obfs';
            $pluginOpts = ['mode' => 'http'];
            if ($httpObfs['host'] !== '') {
                $pluginOpts['host'] = $httpObfs['host'];
            }
            if ($httpObfs['path'] !== '') {
                $pluginOpts['path'] = $httpObfs['path'];
            }
            $array['plugin-opts'] = $pluginOpts;
        }
        if (ServerNormalizer::udpOverTcp($server)) {
            $array['udp-over-tcp'] = true;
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

        $echOpts = self::buildEchOpts($server);
        if (ServerNormalizer::tlsMode($server) > 0) {
            $array['tls'] = true;
            $array['skip-cert-verify'] = ServerNormalizer::allowInsecure($server);
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $array['servername'] = $sni;
            }
            $alpn = ServerNormalizer::alpn($server);
            if (empty($alpn) && ((string)($server['network'] ?? 'tcp')) === 'xhttp') {
                $alpn = ['h2'];
            }
            if (!empty($alpn)) {
                $array['alpn'] = $alpn;
            }
            if ($echOpts !== null) {
                $array['ech-opts'] = $echOpts;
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

    public static function buildVless($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'name' => $server['name'],
            'type' => 'vless',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'uuid' => $uuid,
            'udp' => true,
        ];

        if (!empty($server['flow'])) {
            $array['flow'] = $server['flow'];
        }

        $tlsMode = ServerNormalizer::tlsMode($server);
        $echOpts = self::buildEchOpts($server);
        if ($tlsMode > 0) {
            $array['tls'] = true;
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $array['servername'] = $sni;
            }
            $alpn = ServerNormalizer::alpn($server);
            if (empty($alpn) && ((string)($server['network'] ?? 'tcp')) === 'xhttp') {
                $alpn = ['h2'];
            }
            if (!empty($alpn)) {
                $array['alpn'] = $alpn;
            }
            if ($tlsMode === 2) {
                $array['reality-opts'] = [
                    'public-key' => ServerNormalizer::publicKey($server),
                    'short-id' => ServerNormalizer::shortId($server),
                ];
                $array['client-fingerprint'] = ServerNormalizer::fingerprint($server, 'chrome');
            } else {
                $array['skip-cert-verify'] = ServerNormalizer::allowInsecure($server);
                if ($echOpts !== null) {
                    $array['ech-opts'] = $echOpts;
                } else {
                    $array['client-fingerprint'] = ServerNormalizer::fingerprint($server, 'chrome');
                }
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
                if (isset($ns['header']['request']['path'][0])) {
                    $array['http-opts']['path'] = $ns['header']['request']['path'][0];
                }
            }
        } elseif ($network === 'ws') {
            $array['network'] = 'ws';
            $wsOpts = [];
            if (!empty($ns['path'])) {
                $wsOpts['path'] = $ns['path'];
            }
            if (!empty($ns['headers']['Host'])) {
                $wsOpts['headers'] = ['Host' => $ns['headers']['Host']];
            }
            $array['ws-opts'] = $wsOpts;
        } elseif ($network === 'grpc') {
            $array['network'] = 'grpc';
            $array['grpc-opts'] = [];
            if (isset($ns['serviceName'])) {
                $array['grpc-opts']['grpc-service-name'] = $ns['serviceName'];
            }
        } elseif ($network === 'xhttp') {
            $array['network'] = 'xhttp';
            $array['xhttp-opts'] = self::buildXhttpOpts($ns);
        }

        $encryption = ServerNormalizer::vlessEncryptionString($server);
        if ($encryption !== null) {
            $array['encryption'] = $encryption;
        }

        return $array;
    }

    private static function buildXhttpReuseSettings(array $xmux): array
    {
        $reuse = [];
        if (isset($xmux['maxConnections']) && $xmux['maxConnections'] !== '') {
            $reuse['max-connections'] = (string)$xmux['maxConnections'];
        }
        if (isset($xmux['maxConcurrency']) && $xmux['maxConcurrency'] !== '') {
            $reuse['max-concurrency'] = (string)$xmux['maxConcurrency'];
        }
        if (isset($xmux['cMaxReuseTimes']) && $xmux['cMaxReuseTimes'] !== '') {
            $reuse['c-max-reuse-times'] = (string)$xmux['cMaxReuseTimes'];
        }
        if (isset($xmux['hMaxRequestTimes']) && $xmux['hMaxRequestTimes'] !== '') {
            $reuse['h-max-request-times'] = (string)$xmux['hMaxRequestTimes'];
        }
        if (isset($xmux['hMaxReusableSecs']) && $xmux['hMaxReusableSecs'] !== '') {
            $reuse['h-max-reusable-secs'] = (string)$xmux['hMaxReusableSecs'];
        }
        if (isset($xmux['hKeepAlivePeriod']) && $xmux['hKeepAlivePeriod'] !== '') {
            $reuse['h-keep-alive-period'] = (int)$xmux['hKeepAlivePeriod'];
        }
        return $reuse;
    }

    private static function buildXhttpOpts(array $ns): array
    {
        $opts = [];
        if (isset($ns['path']) && $ns['path'] !== '') $opts['path'] = $ns['path'];
        if (isset($ns['host']) && $ns['host'] !== '') $opts['host'] = $ns['host'];
        if (isset($ns['mode']) && $ns['mode'] !== '') $opts['mode'] = $ns['mode'];

        $extra = is_array($ns['extra'] ?? null) ? $ns['extra'] : [];
        if (!empty($extra)) {
            if (!empty($extra['headers']) && is_array($extra['headers'])) {
                $opts['headers'] = $extra['headers'];
            }
            if (array_key_exists('noGRPCHeader', $extra)) {
                $opts['no-grpc-header'] = (bool)$extra['noGRPCHeader'];
            }
            $strMap = [
                'xPaddingBytes' => 'x-padding-bytes',
                'xPaddingPlacement' => 'x-padding-placement',
                'xPaddingMethod' => 'x-padding-method',
                'xPaddingKey' => 'x-padding-key',
                'xPaddingHeader' => 'x-padding-header',
                'scMaxEachPostBytes' => 'sc-max-each-post-bytes',
                'scMinPostsIntervalMs' => 'sc-min-posts-interval-ms',
                'uplinkHTTPMethod' => 'uplink-http-method',
                'uplinkDataPlacement' => 'uplink-data-placement',
                'uplinkDataKey' => 'uplink-data-key',
                'uplinkChunkSize' => 'uplink-chunk-size',
                'sessionPlacement' => 'session-placement',
                'sessionKey' => 'session-key',
                'sessionTable' => 'session-table',
                'sessionLength' => 'session-length',
                'seqPlacement' => 'seq-placement',
                'seqKey' => 'seq-key',
            ];
            foreach ($strMap as $src => $dst) {
                if (isset($extra[$src]) && $extra[$src] !== '') {
                    $opts[$dst] = (string)$extra[$src];
                }
            }
            if (array_key_exists('xPaddingObfsMode', $extra)) {
                $opts['x-padding-obfs-mode'] = (bool)$extra['xPaddingObfsMode'];
            }
            if (!empty($extra['xmux']) && is_array($extra['xmux'])) {
                $reuse = self::buildXhttpReuseSettings($extra['xmux']);
                if (!empty($reuse)) {
                    $opts['reuse-settings'] = $reuse;
                }
            }
            if (!empty($extra['downloadSettings']) && is_array($extra['downloadSettings'])) {
                $dl = $extra['downloadSettings'];
                $dlOpts = [];
                if (!empty($dl['address'])) $dlOpts['server'] = (string)$dl['address'];
                if (!empty($dl['port'])) $dlOpts['port'] = (int)$dl['port'];
                $dlSecurity = (string)($dl['security'] ?? '');
                if ($dlSecurity === 'tls' || $dlSecurity === 'reality') {
                    $dlOpts['tls'] = true;
                }
                // Stash uses `sni` (unlike Mihomo's `servername`) in download-settings
                if (!empty($dl['tlsSettings']['serverName'])) {
                    $dlOpts['sni'] = (string)$dl['tlsSettings']['serverName'];
                } elseif (!empty($dl['realitySettings']['serverName'])) {
                    $dlOpts['sni'] = (string)$dl['realitySettings']['serverName'];
                }
                if (isset($dl['tlsSettings']['allowInsecure'])) {
                    $dlOpts['skip-cert-verify'] = (bool)$dl['tlsSettings']['allowInsecure'];
                }
                if (!empty($dl['tlsSettings']['alpn']) && is_array($dl['tlsSettings']['alpn'])) {
                    $dlOpts['alpn'] = array_values($dl['tlsSettings']['alpn']);
                }
                if (!empty($dl['tlsSettings']['fingerprint'])) {
                    $dlOpts['client-fingerprint'] = (string)$dl['tlsSettings']['fingerprint'];
                }
                if ($dlSecurity === 'reality' && !empty($dl['realitySettings']) && is_array($dl['realitySettings'])) {
                    $dlReality = [
                        'public-key' => (string)($dl['realitySettings']['publicKey'] ?? $dl['realitySettings']['public_key'] ?? ''),
                        'short-id' => (string)($dl['realitySettings']['shortId'] ?? $dl['realitySettings']['short_id'] ?? ''),
                    ];
                    if (!empty($dl['realitySettings']['fingerprint'])) {
                        $dlOpts['client-fingerprint'] = (string)$dl['realitySettings']['fingerprint'];
                    }
                    $dlOpts['reality-opts'] = $dlReality;
                }
                if (!empty($dl['xhttpSettings']['path'])) $dlOpts['path'] = (string)$dl['xhttpSettings']['path'];
                if (!empty($dl['xhttpSettings']['host'])) $dlOpts['host'] = (string)$dl['xhttpSettings']['host'];
                if (!empty($dl['xhttpSettings']['extra']['headers']) && is_array($dl['xhttpSettings']['extra']['headers'])) {
                    $dlOpts['headers'] = $dl['xhttpSettings']['extra']['headers'];
                }
                if (!empty($dl['xhttpSettings']['extra']['xmux']) && is_array($dl['xhttpSettings']['extra']['xmux'])) {
                    $dlReuse = self::buildXhttpReuseSettings($dl['xhttpSettings']['extra']['xmux']);
                    if (!empty($dlReuse)) {
                        $dlOpts['reuse-settings'] = $dlReuse;
                    }
                }
                if (!empty($dlOpts)) {
                    $opts['download-settings'] = $dlOpts;
                }
            }
        }

        return $opts;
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
        $echOpts = self::buildEchOpts($server);
        if ($echOpts !== null) {
            $array['ech-opts'] = $echOpts;
        }
        return $array;
    }

    public static function buildTuic($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'name' => $server['name'],
            'type' => 'tuic',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'version' => 5,
            'uuid' => $password,
            'password' => $password,
            'alpn' => ServerNormalizer::alpn($server, ['h3']),
            'disable-sni' => !empty($server['disable_sni']),
            'reduce-rtt' => !empty($server['zero_rtt_handshake']),
            'udp-relay-mode' => !empty($server['udp_relay_mode']) ? $server['udp_relay_mode'] : 'native',
            'congestion-controller' => !empty($server['congestion_control']) ? $server['congestion_control'] : 'bbr',
            'heartbeat-interval' => ServerNormalizer::tuicHeartbeatMs($server, 10000),
            'skip-cert-verify' => ServerNormalizer::allowInsecure($server),
        ];
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $array['sni'] = $sni;
        }
        $echOpts = self::buildEchOpts($server);
        if ($echOpts !== null) {
            $array['ech-opts'] = $echOpts;
        }
        return $array;
    }

    public static function buildHysteria($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        if ((int)($server['version'] ?? 1) === 2) {
            return self::buildHysteria2($password, $server);
        }

        $array = [
            'name' => $server['name'],
            'type' => 'hysteria',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'auth_str' => $password,
            'udp' => true,
            'skip-cert-verify' => ServerNormalizer::allowInsecure($server),
            'up' => $server['down_mbps'] ?? 0,
            'down' => $server['up_mbps'] ?? 0,
            'protocol' => 'udp',
        ];
        $ports = ServerNormalizer::portHoppingRange($server);
        if ($ports !== null) {
            $array['ports'] = $ports;
        }
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $array['sni'] = $sni;
        }
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $array['obfs'] = $server['obfs_password'];
        }
        return $array;
    }

    public static function buildHysteria2($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $array = [
            'name' => $server['name'],
            'type' => 'hysteria2',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'skip-cert-verify' => ServerNormalizer::allowInsecure($server),
            'udp' => true,
        ];
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $array['sni'] = $sni;
        }
        $ports = ServerNormalizer::portHoppingRange($server);
        if ($ports !== null) {
            $array['ports'] = $ports;
            $array['hop-interval'] = ServerNormalizer::hopInterval($server, 30);
        }
        $cwnd = ServerNormalizer::cwnd($server);
        if ($cwnd !== null) {
            $array['cwnd'] = $cwnd;
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['fast-open'] = $tfo;
        }
        if (!empty($server['down_mbps']) && (int)$server['down_mbps'] > 0) {
            $array['up-speed'] = (int)$server['down_mbps'];
        }
        if (!empty($server['up_mbps']) && (int)$server['up_mbps'] > 0) {
            $array['down-speed'] = (int)$server['up_mbps'];
        }
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $array['obfs'] = $server['obfs'];
            $array['obfs-password'] = $server['obfs_password'];
        }
        $echOpts = self::buildEchOpts($server);
        if ($echOpts !== null) {
            $array['ech-opts'] = $echOpts;
        }
        return $array;
    }

    public static function buildAnyTLS($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $session = ServerNormalizer::anytlsSessionConfig($server);
        $array = [
            'name' => $server['name'],
            'type' => 'anytls',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'alpn' => ServerNormalizer::alpn($server, ['h2', 'http/1.1']),
            'skip-cert-verify' => ServerNormalizer::allowInsecure($server),
            'idle-session-check-interval' => $session['idle_session_check_interval'],
            'idle-session-timeout' => $session['idle_session_timeout'],
            'min-idle-session' => $session['min_idle_session'],
        ];
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $array['sni'] = $sni;
        }
        $echOpts = self::buildEchOpts($server);
        if ($echOpts !== null) {
            $array['ech-opts'] = $echOpts;
        } else {
            $array['client-fingerprint'] = ServerNormalizer::fingerprint($server, 'chrome');
        }
        return $array;
    }

    private function isRegex($exp)
    {
        return @preg_match($exp, '') !== false;
    }

    private function isMatch($exp, $str)
    {
        try {
            return preg_match($exp, $str);
        } catch (\Exception $e) {
            return false;
        }
    }
}
