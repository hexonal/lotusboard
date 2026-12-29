<?php

namespace App\Protocols;

use App\Protocols\Support\ServerNormalizer;
use Symfony\Component\Yaml\Yaml;

class ClashMeta
{
    public $flag = 'meta';
    protected $servers;
    protected $user;

    public function __construct($user, $servers)
    {
        $this->user = $user;
        $this->servers = $servers;
    }

    public static function resolveTemplatePath(string $basePath): ?string
    {
        foreach ([
            $basePath . '/resources/rules/custom.meta.yaml',
            $basePath . '/resources/rules/custom.clash.yaml',
            $basePath . '/resources/rules/default.meta.yaml',
            $basePath . '/resources/rules/default.clash.yaml',
        ] as $templatePath) {
            if (file_exists($templatePath)) {
                return $templatePath;
            }
        }
        return null;
    }

    public function handle()
    {
        $servers = $this->servers;
        $user = $this->user;
        $appName = config('v2board.app_name', 'V2Board');
        $templatePath = self::resolveTemplatePath(base_path());
        $config = $templatePath !== null ? Yaml::parseFile($templatePath) : null;
        if (!is_array($config)) {
            $config = ['proxies' => [], 'proxy-groups' => []];
        }
        $proxy = [];
        $proxies = [];

        foreach ($servers as $rawItem) {
            $built = self::buildProxy($user['uuid'], $rawItem);
            if ($built !== null) {
                $proxy[] = $built;
                $proxies[] = $built['name'];
            }
        }

        $config['proxies'] = array_merge(is_array($config['proxies'] ?? null) ? $config['proxies'] : [], $proxy);
        ServerNormalizer::populateAndPruneClashGroups($config, $proxies);

        $yaml = Yaml::dump($config, 2, 4, Yaml::DUMP_EMPTY_ARRAY_AS_SEQUENCE);
        $yaml = str_replace('$app_name', $appName, $yaml);

        return ServerNormalizer::makeResponse($yaml, 'text/yaml', $user, $appName, [
            'Content-Disposition' => "attachment;filename*=UTF-8''" . rawurlencode($appName),
        ]);
    }

    /**
     * Shared Mihomo / ClashMeta proxy node builder used by ClashMeta, Clash, and AppController.
     *
     * @param string $uuid
     * @param array<string,mixed> $rawItem
     * @return array<string,mixed>|null
     */
    public static function buildProxy($uuid, array $rawItem): ?array
    {
        $item = ServerNormalizer::normalize($rawItem);
        if (!self::isSupported($item)) {
            return null;
        }
        switch ($item['type'] ?? '') {
            case 'shadowsocks':
                return self::buildShadowsocks($uuid, $item);
            case 'vmess':
                return self::buildVmess($uuid, $item);
            case 'vless':
                return self::buildVless($uuid, $item);
            case 'trojan':
                return self::buildTrojan($uuid, $item);
            case 'tuic':
                return self::buildTuic($uuid, $item);
            case 'anytls':
                return self::buildAnyTLS($uuid, $item);
            case 'hysteria':
                return self::buildHysteria($uuid, $item);
            case 'hysteria2':
                return self::buildHysteria2($uuid, $item);
            default:
                return null;
        }
    }

    /**
     * Valid Shadowsocks ciphers accepted by Mihomo (AEAD, SS-2022, and legacy stream ciphers).
     */
    private const SUPPORTED_SS_CIPHERS = [
        'aes-128-gcm',
        'aes-192-gcm',
        'aes-256-gcm',
        'chacha20-ietf-poly1305',
        'xchacha20-ietf-poly1305',
        '2022-blake3-aes-128-gcm',
        '2022-blake3-aes-256-gcm',
        '2022-blake3-chacha20-poly1305',
        'aes-128-ctr',
        'aes-192-ctr',
        'aes-256-ctr',
        'aes-128-cfb',
        'aes-192-cfb',
        'aes-256-cfb',
        'chacha20-ietf',
        'rc4-md5',
        'none',
        'plain',
    ];

    public static function isSupported(array $server): bool
    {
        $server = ServerNormalizer::normalize($server);
        // Mihomo does not support Xray FinalMask XMC
        if (ServerNormalizer::isXmc($server)) {
            return false;
        }
        // Mihomo explicitly rejects AnyTLS + REALITY
        if (($server['type'] ?? '') === 'anytls' && ServerNormalizer::isReality($server)) {
            return false;
        }
        // Mihomo v1.19.x RealityOptions lacks mldsa65Verify (PQ REALITY cert signature)
        if (ServerNormalizer::isReality($server) && ServerNormalizer::hasMldsa65Verify($server)) {
            return false;
        }
        if (($server['type'] ?? '') === 'shadowsocks') {
            $cipher = strtolower(trim((string)($server['cipher'] ?? '')));
            if ($cipher === '' || !in_array($cipher, self::SUPPORTED_SS_CIPHERS, true)) {
                return false;
            }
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
                // Mihomo expects a single raw Base64 ECHConfigList string (not an array or PEM)
                return [
                    'enable' => true,
                    'config' => $b64,
                ];
            }
        }
        return null;
    }

    private static function buildRealityOpts(array $server): array
    {
        $ts = ServerNormalizer::tlsSettings($server);
        $opts = [
            'public-key' => ServerNormalizer::publicKey($server),
            'short-id' => ServerNormalizer::shortId($server),
        ];
        // Default true: verified compatible with hexonal/REALITY@v0.0.0-fix3 & required by Xray v26.9.8+
        $supportPq = array_key_exists('support_x25519mlkem768', $ts)
            ? filter_var($ts['support_x25519mlkem768'], FILTER_VALIDATE_BOOLEAN)
            : true;
        if ($supportPq) {
            $opts['support-x25519mlkem768'] = true;
        }
        $spx = ServerNormalizer::spiderX($server);
        if ($spx !== '') {
            $opts['spider-x'] = $spx;
        }
        return $opts;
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
            if (isset($extra['xPaddingBytes']) && $extra['xPaddingBytes'] !== '') {
                $opts['x-padding-bytes'] = (string)$extra['xPaddingBytes'];
            }
            if (array_key_exists('xPaddingObfsMode', $extra)) {
                $opts['x-padding-obfs-mode'] = (bool)$extra['xPaddingObfsMode'];
            }
            if (isset($extra['scMaxEachPostBytes']) && $extra['scMaxEachPostBytes'] !== '') {
                $opts['sc-max-each-post-bytes'] = (string)$extra['scMaxEachPostBytes'];
            }
            if (isset($extra['scMinPostsIntervalMs']) && $extra['scMinPostsIntervalMs'] !== '') {
                $opts['sc-min-posts-interval-ms'] = (string)$extra['scMinPostsIntervalMs'];
            }
            if (!empty($extra['uplinkHTTPMethod'])) {
                $opts['uplink-http-method'] = (string)$extra['uplinkHTTPMethod'];
            }
            if (!empty($extra['uplinkDataPlacement'])) {
                $opts['uplink-data-placement'] = (string)$extra['uplinkDataPlacement'];
            }
            if (isset($extra['uplinkDataKey']) && $extra['uplinkDataKey'] !== '') {
                $opts['uplink-data-key'] = (string)$extra['uplinkDataKey'];
            }
            if (isset($extra['uplinkChunkSize']) && $extra['uplinkChunkSize'] !== '') {
                $opts['uplink-chunk-size'] = (string)$extra['uplinkChunkSize'];
            }
            if (!empty($extra['xmux']) && is_array($extra['xmux'])) {
                $xmux = $extra['xmux'];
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
                if (!empty($dl['tlsSettings']['serverName'])) {
                    $dlOpts['servername'] = (string)$dl['tlsSettings']['serverName'];
                } elseif (!empty($dl['realitySettings']['serverName'])) {
                    $dlOpts['servername'] = (string)$dl['realitySettings']['serverName'];
                }
                if (!empty($dl['tlsSettings']['alpn']) && is_array($dl['tlsSettings']['alpn'])) {
                    $dlOpts['alpn'] = array_values($dl['tlsSettings']['alpn']);
                }
                if ($dlSecurity === 'reality' && !empty($dl['realitySettings']) && is_array($dl['realitySettings'])) {
                    $dlOpts['reality-opts'] = [
                        'public-key' => (string)($dl['realitySettings']['publicKey'] ?? $dl['realitySettings']['public_key'] ?? ''),
                        'short-id' => (string)($dl['realitySettings']['shortId'] ?? $dl['realitySettings']['short_id'] ?? ''),
                        'support-x25519mlkem768' => true,
                    ];
                }
                if (!empty($dl['xhttpSettings']['path'])) $dlOpts['path'] = (string)$dl['xhttpSettings']['path'];
                if (!empty($dl['xhttpSettings']['host'])) $dlOpts['host'] = (string)$dl['xhttpSettings']['host'];
                if (!empty($dlOpts)) {
                    $opts['download-settings'] = $dlOpts;
                }
            }
        }

        return $opts;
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
            $pluginOpts = [
                'mode' => 'http',
                'host' => $httpObfs['host'],
            ];
            if ($httpObfs['path'] !== '') {
                $pluginOpts['path'] = $httpObfs['path'];
            }
            $array['plugin-opts'] = $pluginOpts;
        }
        if (ServerNormalizer::udpOverTcp($server)) {
            $array['udp-over-tcp'] = true;
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tfo'] = $tfo;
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
            if ($echOpts !== null) {
                $array['ech-opts'] = $echOpts;
            } else {
                $fp = ServerNormalizer::fingerprint($server, '');
                if ($fp !== '') {
                    $array['client-fingerprint'] = $fp;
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
        } elseif ($network === 'httpupgrade') {
            $array['network'] = 'ws';
            $wsOpts = [
                'v2ray-http-upgrade' => true,
                'v2ray-http-upgrade-fast-open' => false,
            ];
            if (!empty($ns['path'])) {
                $wsOpts['path'] = $ns['path'];
            }
            $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
            if ($host !== '') {
                $wsOpts['headers'] = ['Host' => $host];
            }
            $array['ws-opts'] = $wsOpts;
        } elseif ($network === 'grpc') {
            $array['network'] = 'grpc';
            $array['grpc-opts'] = [];
            if (isset($ns['serviceName'])) {
                $array['grpc-opts']['grpc-service-name'] = $ns['serviceName'];
            }
        }

        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tfo'] = $tfo;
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
            'packet-encoding' => 'xudp',
        ];

        if (!empty($server['flow'])) {
            $array['flow'] = $server['flow'];
        }

        $tlsMode = ServerNormalizer::tlsMode($server);
        $echOpts = self::buildEchOpts($server);
        if ($tlsMode > 0) {
            $array['tls'] = true;
            if ($tlsMode !== 2) {
                $array['skip-cert-verify'] = ServerNormalizer::allowInsecure($server);
            }
            if ($echOpts === null) {
                $array['client-fingerprint'] = ServerNormalizer::fingerprint($server, 'chrome');
            }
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
                $array['reality-opts'] = self::buildRealityOpts($server);
            } elseif ($echOpts !== null) {
                $array['ech-opts'] = $echOpts;
            }
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tfo'] = $tfo;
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
            $array['ws-opts'] = $wsOpts;
        } elseif ($network === 'httpupgrade') {
            $array['network'] = 'ws';
            $wsOpts = [
                'v2ray-http-upgrade' => true,
                'v2ray-http-upgrade-fast-open' => false,
            ];
            if (!empty($ns['path'])) {
                $wsOpts['path'] = $ns['path'];
            }
            $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
            if ($host !== '') {
                $wsOpts['headers'] = ['Host' => $host];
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
            $wsOpts = [];
            if (!empty($ns['path'])) {
                $wsOpts['path'] = $ns['path'];
            }
            if (!empty($ns['headers']['Host'])) {
                $wsOpts['headers']['Host'] = $ns['headers']['Host'];
            }
            $array['ws-opts'] = $wsOpts;
        } elseif ($network === 'httpupgrade') {
            $array['network'] = 'ws';
            $wsOpts = [
                'v2ray-http-upgrade' => true,
                'v2ray-http-upgrade-fast-open' => false,
            ];
            if (!empty($ns['path'])) {
                $wsOpts['path'] = $ns['path'];
            }
            $host = $ns['host'] ?? ($ns['headers']['Host'] ?? '');
            if ($host !== '') {
                $wsOpts['headers'] = ['Host' => $host];
            }
            $array['ws-opts'] = $wsOpts;
        }

        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $array['sni'] = $sni;
        }
        $array['skip-cert-verify'] = ServerNormalizer::allowInsecure($server);
        $alpn = ServerNormalizer::alpn($server);
        if (!empty($alpn)) {
            $array['alpn'] = $alpn;
        }
        $echOpts = self::buildEchOpts($server);
        if ($echOpts !== null) {
            $array['ech-opts'] = $echOpts;
        } else {
            $fp = ServerNormalizer::fingerprint($server, '');
            if ($fp !== '') {
                $array['client-fingerprint'] = $fp;
            }
        }
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tfo'] = $tfo;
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
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['fast-open'] = $tfo;
        }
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

    public static function buildAnyTLS($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $echOpts = self::buildEchOpts($server);
        $session = ServerNormalizer::anytlsSessionConfig($server);
        $array = [
            'name' => $server['name'],
            'type' => 'anytls',
            'server' => $server['host'],
            'port' => ServerNormalizer::firstPort($server),
            'password' => $password,
            'udp' => true,
            'alpn' => ServerNormalizer::alpn($server, ['h2', 'http/1.1']),
            'skip-cert-verify' => ServerNormalizer::allowInsecure($server),
            'idle-session-check-interval' => $session['idle_session_check_interval'],
            'idle-session-timeout' => $session['idle_session_timeout'],
            'min-idle-session' => $session['min_idle_session'],
        ];
        $tfo = ServerNormalizer::tfo($server);
        if ($tfo !== null) {
            $array['tfo'] = $tfo;
        }
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $array['sni'] = $sni;
        }
        if ($echOpts !== null) {
            $array['ech-opts'] = $echOpts;
        } else {
            $array['client-fingerprint'] = ServerNormalizer::fingerprint($server, 'chrome');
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
            'alpn' => ServerNormalizer::alpn($server, ['h3']),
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
        // Mihomo Hysteria2Option ignores `fast-open`, but supports `bbr-profile` and QUIC receive windows.
        $quicParams = ServerNormalizer::quicParams($server);
        if (!empty($quicParams['bbr_profile'])) {
            $array['bbr-profile'] = $quicParams['bbr_profile'];
        }
        $quicWindowMap = [
            'init_stream_receive_window' => 'initial-stream-receive-window',
            'max_stream_receive_window' => 'max-stream-receive-window',
            'init_conn_receive_window' => 'initial-connection-receive-window',
            'max_conn_receive_window' => 'max-connection-receive-window',
        ];
        foreach ($quicWindowMap as $srcKey => $dstKey) {
            if (!empty($quicParams[$srcKey])) {
                $array[$dstKey] = (int)$quicParams[$srcKey];
            }
        }
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $array['obfs'] = $server['obfs'];
            $array['obfs-password'] = $server['obfs_password'];
        }
        if (!empty($server['down_mbps']) && (int)$server['down_mbps'] > 0) {
            $array['up'] = (int)$server['down_mbps'] . ' Mbps';
        }
        if (!empty($server['up_mbps']) && (int)$server['up_mbps'] > 0) {
            $array['down'] = (int)$server['up_mbps'] . ' Mbps';
        }
        $echOpts = self::buildEchOpts($server);
        if ($echOpts !== null) {
            $array['ech-opts'] = $echOpts;
        }
        return $array;
    }

    protected function isMatch($exp, $str)
    {
        return @preg_match($exp, $str);
    }

    protected function isRegex($exp)
    {
        return @preg_match($exp, '') !== false;
    }
}
