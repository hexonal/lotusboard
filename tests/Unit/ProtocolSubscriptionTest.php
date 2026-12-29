<?php

namespace Tests\Unit;

use App\Http\Controllers\V1\Client\ClientController;
use App\Protocols\Clash;
use App\Protocols\ClashMeta;
use App\Protocols\ClashNyanpasu;
use App\Protocols\ClashVerge;
use App\Protocols\General;
use App\Protocols\Loon;
use App\Protocols\Passwall;
use App\Protocols\QuantumultX;
use App\Protocols\SagerNet;
use App\Protocols\Shadowrocket;
use App\Protocols\Shadowsocks;
use App\Protocols\Singbox\Singbox;
use App\Protocols\Singbox\SingboxOld;
use App\Protocols\SSRPlus;
use App\Protocols\Stash;
use App\Protocols\Support\ServerNormalizer;
use App\Protocols\Surfboard;
use App\Protocols\Surge;
use App\Protocols\V2rayN;
use App\Protocols\V2rayNG;
use App\Protocols\v2RayTun;
use App\Utils\Helper;
use PHPUnit\Framework\TestCase;

class ProtocolSubscriptionTest extends TestCase
{
    private function sampleUser(): array
    {
        return [
            'id' => 1,
            'uuid' => '11111111-2222-4333-8444-555555555555',
            'token' => 'test-subscribe-token',
            'u' => 10 * 1024 * 1024 * 1024,
            'd' => 20 * 1024 * 1024 * 1024,
            'transfer_enable' => 100 * 1024 * 1024 * 1024,
            'expired_at' => 1893456000,
        ];
    }

    private function vlessRealityXhttpServer(array $overrides = []): array
    {
        return array_merge([
            'id' => 101,
            'type' => 'v2node',
            'protocol' => 'vless',
            'name' => 'VLESS-Reality-XHTTP',
            'host' => 'vless.example.com',
            'port' => 443,
            'tls' => 2,
            'flow' => 'xtls-rprx-vision',
            'encryption' => 'mlkem768x25519plus',
            'encryption_settings' => [
                'mode' => 'native',
                'rtt' => '1rtt',
                'client_padding' => '100-111-1111',
                'password' => 'enc-secret-key',
            ],
            'network' => 'xhttp',
            'network_settings' => [
                'path' => '/xhttp',
                'host' => 'cdn.example.com',
                'mode' => 'auto',
                'extra' => [
                    'noGRPCHeader' => true,
                    'xPaddingBytes' => '100-1000',
                    'xmux' => [
                        'maxConnections' => '1-8',
                        'hKeepAlivePeriod' => 10,
                    ],
                    'downloadSettings' => [
                        'address' => 'dl.example.com',
                        'port' => 8443,
                        'security' => 'reality',
                        'xhttpSettings' => ['path' => '/dl', 'host' => 'dl.example.com'],
                        'realitySettings' => [
                            'serverName' => 'dl.apple.com',
                            'publicKey' => 'dl-pbk',
                            'shortId' => 'abcd',
                        ],
                    ],
                ],
            ],
            'tls_settings' => [
                'server_name' => 'www.apple.com',
                'public_key' => 'test-public-key',
                'short_id' => '1234abcd',
                'spider_x' => '/index',
                'fingerprint' => 'chrome',
            ],
            'created_at' => 1700000000,
        ], $overrides);
    }

    public function testGenerateEchKeyPairMatchesRfc9460AndXrayWireFormat(): void
    {
        $pair = Helper::generateEchKeyPair('cloudflare-ech.com');
        $this->assertArrayHasKey('ech_key', $pair);
        $this->assertArrayHasKey('ech_config', $pair);

        $configListBytes = base64_decode($pair['ech_config'], true);
        $this->assertNotFalse($configListBytes);
        $this->assertGreaterThan(6, strlen($configListBytes));

        // RFC 9460 ECHConfigList: 2-byte big-endian outer length prefix
        $listLen = unpack('n', substr($configListBytes, 0, 2))[1];
        $this->assertSame(strlen($configListBytes) - 2, $listLen);

        $singleEchConfig = substr($configListBytes, 2);
        $version = unpack('n', substr($singleEchConfig, 0, 2))[1];
        $contentsLen = unpack('n', substr($singleEchConfig, 2, 2))[1];
        $this->assertSame(0xfe0d, $version);
        $this->assertSame(strlen($singleEchConfig) - 4, $contentsLen);

        // Xray ConvertToGoECHKeys format: uint16(len(priv)) || priv || uint16(len(echConfig)) || echConfig
        $serverKeysBytes = base64_decode($pair['ech_key'], true);
        $this->assertNotFalse($serverKeysBytes);
        $privLen = unpack('n', substr($serverKeysBytes, 0, 2))[1];
        $this->assertSame(32, $privLen);
        $privKey = substr($serverKeysBytes, 2, 32);
        $cfgLen = unpack('n', substr($serverKeysBytes, 34, 2))[1];
        $serverEchConfig = substr($serverKeysBytes, 36, $cfgLen);
        $this->assertSame(36 + $cfgLen, strlen($serverKeysBytes));
        $this->assertSame($singleEchConfig, $serverEchConfig);

        // Verify X25519 public key embedded in ECHConfig matches private key
        $pubLen = unpack('n', substr($singleEchConfig, 7, 2))[1];
        $this->assertSame(32, $pubLen);
        $embeddedPubKey = substr($singleEchConfig, 9, 32);
        if (function_exists('sodium_crypto_scalarmult_base')) {
            $this->assertSame(sodium_crypto_scalarmult_base($privKey), $embeddedPubKey);
        }
    }

    public function testClientControllerRoutesModernClientsAndSingboxVersions(): void
    {
        $controller = new ClientController();
        $user = $this->sampleUser();
        $servers = [];

        $cases = [
            'FlClash/v0.8.90' => ClashMeta::class,
            'ClashMi/1.0.2' => ClashMeta::class,
            'mihomo/1.19.1' => ClashMeta::class,
            'clash.party/1.5.0' => ClashMeta::class,
            'mihomo.party/1.5.0' => ClashMeta::class,
            'ClashX Meta/1.4.0' => ClashMeta::class,
            'Koala Clash/0.2.0' => ClashMeta::class,
            'clash-verge/v2.2.0' => ClashVerge::class,
            'clash-nyanpasu/1.6.1' => ClashNyanpasu::class,
            'Clash/1.18.0' => Clash::class,
            'Stash/3.0.1' => Stash::class,
            'Shadowrocket/2400' => Shadowrocket::class,
            'Surge iOS/6.0.0' => Surge::class,
            'Loon/3.2.5' => Loon::class,
            'Quantumult%20X/1.7.0' => QuantumultX::class,
            'Surfboard/2.36.0' => Surfboard::class,
            'v2rayN/7.10.0' => V2rayN::class,
            'v2rayNG/1.9.30' => V2rayNG::class,
            'v2RayTun/2.5.0' => v2RayTun::class,
            'Happ/2.0.0' => v2RayTun::class,
            'SagerNet/1.0.0' => SagerNet::class,
            'Passwall' => Passwall::class,
            'SSRPlus' => SSRPlus::class,
            'Shadowsocks/1.0' => Shadowsocks::class,
            // Version comparison must NOT use lexicographic string compare ('1.9.0' < '1.12.0')
            'sing-box 1.9.0' => SingboxOld::class,
            'sing-box/1.11.9' => SingboxOld::class,
            'sing-box-old' => SingboxOld::class,
            'sing-box 1.12.0' => Singbox::class,
            'sing-box/1.13.4' => Singbox::class,
            'sing-box 1.14.6' => Singbox::class,
            'SFA/1.14.6 (sing-box 1.14.6)' => Singbox::class,
            'sfa' => Singbox::class,
            'sing-box' => Singbox::class,
            '' => General::class,
        ];

        foreach ($cases as $ua => $expectedClass) {
            $handler = $controller->resolveHandler($ua, $user, $servers);
            $this->assertInstanceOf($expectedClass, $handler, "Failed routing UA: {$ua}");
        }

        $this->assertInstanceOf(ClashMeta::class, new ClashVerge($user, $servers));
        $this->assertInstanceOf(ClashMeta::class, new ClashNyanpasu($user, $servers));
    }

    public function testClashMetaSupportsPqRealityXhttpHttpUpgradeEchAndFiltersIncompatible(): void
    {
        $uuid = $this->sampleUser()['uuid'];
        $vless = $this->vlessRealityXhttpServer();
        $built = ClashMeta::buildVless($uuid, $vless);

        $this->assertTrue($built['reality-opts']['support-x25519mlkem768']);
        $this->assertSame('/index', $built['reality-opts']['spider-x']);
        $this->assertSame('mlkem768x25519plus.native.1rtt.100-111-1111.enc-secret-key', $built['encryption']);
        $this->assertSame('xhttp', $built['network']);
        $this->assertTrue($built['xhttp-opts']['no-grpc-header']);
        $this->assertSame('100-1000', $built['xhttp-opts']['x-padding-bytes']);
        $this->assertSame('1-8', $built['xhttp-opts']['reuse-settings']['max-connections']);
        $this->assertSame(10, $built['xhttp-opts']['reuse-settings']['h-keep-alive-period']);
        $this->assertSame('dl.example.com', $built['xhttp-opts']['download-settings']['server']);
        $this->assertTrue($built['xhttp-opts']['download-settings']['reality-opts']['support-x25519mlkem768']);

        // WS max-early-data must be nested inside ws-opts; HTTPUpgrade maps to ws-opts.v2ray-http-upgrade
        $wsNode = ClashMeta::buildVless($uuid, [
            'type' => 'vless', 'name' => 'WS', 'host' => 'ws.example.com', 'port' => 443,
            'tls' => 1, 'network' => 'ws',
            'network_settings' => ['path' => '/ws', 'headers' => ['Host' => 'ws.example.com']],
            'tls_settings' => [
                'server_name' => 'ws.example.com',
                'ech' => 'custom',
                'ech_config' => "-----BEGIN ECH CONFIGS-----\nAEn+DQBFtest==\n-----END ECH CONFIGS-----",
            ],
        ]);
        $this->assertArrayNotHasKey('max-early-data', $wsNode);
        $this->assertSame(2048, $wsNode['ws-opts']['max-early-data']);
        $this->assertSame('/ws', $wsNode['ws-opts']['path']);
        // Mihomo ech-opts.config MUST be single raw Base64 string (not array, not PEM)
        $this->assertSame('AEn+DQBFtest==', $wsNode['ech-opts']['config']);
        $this->assertArrayNotHasKey('client-fingerprint', $wsNode);

        // Mihomo ech-opts (cloudflare mode) MUST also omit client-fingerprint to avoid ECH/uTLS conflict
        $cfEchVless = ClashMeta::buildVless($uuid, [
            'type' => 'vless', 'name' => 'CF-ECH', 'host' => 'cf.example.com', 'port' => 443,
            'tls' => 1, 'network' => 'tcp',
            'tls_settings' => [
                'server_name' => 'cf.example.com',
                'ech' => 'cloudflare',
            ],
        ]);
        $this->assertTrue($cfEchVless['ech-opts']['enable']);
        $this->assertSame('cloudflare-ech.com', $cfEchVless['ech-opts']['query-server-name']);
        $this->assertArrayNotHasKey('client-fingerprint', $cfEchVless);

        $huNode = ClashMeta::buildVless($uuid, [
            'type' => 'vless', 'name' => 'HU', 'host' => 'hu.example.com', 'port' => 443,
            'tls' => 1, 'network' => 'httpupgrade',
            'network_settings' => ['path' => '/up', 'host' => 'hu.example.com'],
            'tls_settings' => ['server_name' => 'hu.example.com'],
        ]);
        $this->assertSame('ws', $huNode['network']);
        $this->assertTrue($huNode['ws-opts']['v2ray-http-upgrade']);

        // Hysteria2 ports (no mport) & TUIC default bbr
        $hy2 = ClashMeta::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'Hy2', 'host' => 'hy2.example.com',
            'port' => '443', 'mport' => '20000-30000', 'obfs' => 'salamander', 'obfs_password' => 'secret',
            'server_name' => 'hy2.example.com', 'up_mbps' => 50, 'down_mbps' => 100,
        ]);
        $this->assertSame('20000-30000', $hy2['ports']);
        $this->assertArrayNotHasKey('mport', $hy2);
        $this->assertSame(30, $hy2['hop-interval']);

        $tuic = ClashMeta::buildTuic($uuid, [
            'type' => 'tuic', 'name' => 'Tuic', 'host' => 'tuic.example.com', 'port' => 443,
        ]);
        $this->assertSame('bbr', $tuic['congestion-controller']);
        $this->assertSame(10000, $tuic['heartbeat-interval']);

        // AnyTLS warm pool defaults (min-idle-session=2, idle-session-timeout=60) + explicit 0 override
        $anytlsDefault = ClashMeta::buildAnyTLS($uuid, [
            'type' => 'anytls', 'name' => 'AnyTLS-Warm', 'host' => 'any.example.com', 'port' => 443,
        ]);
        $this->assertSame(2, $anytlsDefault['min-idle-session']);
        $this->assertSame(60, $anytlsDefault['idle-session-timeout']);
        $anytlsZero = ClashMeta::buildAnyTLS($uuid, [
            'type' => 'anytls', 'name' => 'AnyTLS-Zero', 'host' => 'any.example.com', 'port' => 443,
            'network_settings' => ['min_idle_session' => 0, 'idle_session_timeout' => 30, 'tfo' => true],
        ]);
        $this->assertSame(0, $anytlsZero['min-idle-session']);
        $this->assertSame(30, $anytlsZero['idle-session-timeout']);
        $this->assertTrue($anytlsZero['tfo']);

        // XHTTP default ALPN [h2] when unspecified, SS udp-over-tcp, Hy2 cwnd & custom hop_interval
        $this->assertSame(['h2'], $built['alpn']);
        $ssUot = ClashMeta::buildShadowsocks($uuid, [
            'type' => 'shadowsocks', 'name' => 'SS-UoT', 'host' => 'ss.example.com', 'port' => 8388,
            'cipher' => '2022-blake3-aes-256-gcm', 'created_at' => 1700000000,
            'network_settings' => ['udp_over_tcp' => true, 'tfo' => true],
        ]);
        $this->assertTrue($ssUot['udp-over-tcp']);
        $this->assertTrue($ssUot['tfo']);

        $hy2Tuned = ClashMeta::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'Hy2-Tuned', 'host' => 'hy2.example.com',
            'port' => '443', 'mport' => '20000-30000',
            'network_settings' => [
                'hop_interval' => '15-30',
                'cwnd' => 64,
                'tfo' => true,
                'quic_params' => [
                    'bbr_profile' => 'aggressive',
                    'init_stream_receive_window' => 8388608,
                    'max_stream_receive_window' => 16777216,
                    'init_conn_receive_window' => 20971520,
                    'max_conn_receive_window' => 41943040,
                ],
            ],
        ]);
        $this->assertSame('15-30', $hy2Tuned['hop-interval']);
        $this->assertSame(64, $hy2Tuned['cwnd']);
        $this->assertArrayNotHasKey('fast-open', $hy2Tuned);
        $this->assertSame('aggressive', $hy2Tuned['bbr-profile']);
        $this->assertSame(8388608, $hy2Tuned['initial-stream-receive-window']);
        $this->assertSame(16777216, $hy2Tuned['max-stream-receive-window']);
        $this->assertSame(20971520, $hy2Tuned['initial-connection-receive-window']);
        $this->assertSame(41943040, $hy2Tuned['max-connection-receive-window']);

        // Stash mirrors AnyTLS warm pool (with udp=true) & TUIC heartbeat
        $stashAny = Stash::buildAnyTLS($uuid, ['type' => 'anytls', 'name' => 'S-Any', 'host' => 'a.com', 'port' => 443]);
        $this->assertSame(2, $stashAny['min-idle-session']);
        $this->assertSame(60, $stashAny['idle-session-timeout']);
        $this->assertTrue($stashAny['udp']);
        $stashTuic = Stash::buildTuic($uuid, ['type' => 'tuic', 'name' => 'S-Tuic', 'host' => 't.com', 'port' => 443]);
        $this->assertSame(10000, $stashTuic['heartbeat-interval']);

        // Stash & Shadowrocket Hysteria2 auth/bandwidth (up/down Brutal) + port hopping + obfs
        $stashHy2 = Stash::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'S-Hy2', 'host' => 'hy2.example.com',
            'port' => '30000-35000', 'mport' => '30000-35000',
            'obfs' => 'salamander', 'obfs_password' => 'secret',
            'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
            'network_settings' => ['hop_interval' => '15-30', 'cwnd' => 64, 'fast_open' => true],
        ]);
        $this->assertSame($uuid, $stashHy2['auth']);
        $this->assertArrayNotHasKey('password', $stashHy2);
        $this->assertArrayNotHasKey('cwnd', $stashHy2);
        $this->assertSame(30000, $stashHy2['port']);
        $this->assertSame('30000-35000', $stashHy2['ports']);
        $this->assertSame(15, $stashHy2['hop-interval']);
        $this->assertSame(50, $stashHy2['up-speed']);
        $this->assertSame(100, $stashHy2['down-speed']);
        $this->assertTrue($stashHy2['fast-open']);

        $srHy2 = Shadowrocket::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'SR-Hy2', 'host' => 'hy2.example.com',
            'port' => '30000-35000', 'mport' => '30000-35000',
            'obfs' => 'salamander', 'obfs_password' => 'secret',
            'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
            'network_settings' => ['hop_interval' => '15-30'],
        ]);
        $this->assertStringContainsString('mport=30000-35000', $srHy2);
        $this->assertStringContainsString('hop-interval=15', $srHy2);
        $this->assertStringContainsString('download-bandwidth=100', $srHy2);
        $this->assertStringContainsString('upload-bandwidth=50', $srHy2);
        $this->assertStringContainsString('fast-open=true', $srHy2);
        $this->assertStringContainsString('udp-relay=true', $srHy2);

        // Stash full XHTTP support (padding, layout, reuse-settings/XMUX, download-settings with sni)
        $stashXhttp = Stash::buildVless($uuid, [
            'type' => 'vless', 'name' => 'S-XHTTP', 'host' => 'up.example.com', 'port' => 443,
            'tls' => 1, 'network' => 'xhttp',
            'tls_settings' => ['server_name' => 'up.example.com', 'alpn' => ['h3']],
            'network_settings' => [
                'mode' => 'packet-up',
                'path' => '/xhttp',
                'host' => 'up.example.com',
                'extra' => [
                    'headers' => ['User-Agent' => 'CustomUA'],
                    'noGRPCHeader' => true,
                    'xPaddingBytes' => '100-1000',
                    'xPaddingObfsMode' => true,
                    'scMaxEachPostBytes' => '1000000',
                    'scMinPostsIntervalMs' => '30',
                    'uplinkHTTPMethod' => 'POST',
                    'uplinkDataPlacement' => 'header',
                    'uplinkDataKey' => 'X-Uplink',
                    'uplinkChunkSize' => '3000-4000',
                    'sessionPlacement' => 'header',
                    'sessionKey' => 'X-Session-Id',
                    'xmux' => [
                        'maxConcurrency' => '16',
                        'cMaxReuseTimes' => '64',
                        'hKeepAlivePeriod' => 60,
                    ],
                    'downloadSettings' => [
                        'address' => 'dl.example.com',
                        'port' => 443,
                        'security' => 'tls',
                        'tlsSettings' => ['serverName' => 'dl.example.com', 'alpn' => ['h2']],
                        'xhttpSettings' => [
                            'path' => '/dl',
                            'host' => 'dl.example.com',
                            'extra' => ['xmux' => ['maxConcurrency' => '32']],
                        ],
                    ],
                ],
            ],
        ]);
        $this->assertSame('xhttp', $stashXhttp['network']);
        $this->assertSame('packet-up', $stashXhttp['xhttp-opts']['mode']);
        $this->assertSame('100-1000', $stashXhttp['xhttp-opts']['x-padding-bytes']);
        $this->assertTrue($stashXhttp['xhttp-opts']['no-grpc-header']);
        $this->assertSame('16', $stashXhttp['xhttp-opts']['reuse-settings']['max-concurrency']);
        $this->assertSame(60, $stashXhttp['xhttp-opts']['reuse-settings']['h-keep-alive-period']);
        $this->assertSame('dl.example.com', $stashXhttp['xhttp-opts']['download-settings']['server']);
        $this->assertSame('dl.example.com', $stashXhttp['xhttp-opts']['download-settings']['sni']);
        $this->assertArrayNotHasKey('servername', $stashXhttp['xhttp-opts']['download-settings']);
        $this->assertSame('32', $stashXhttp['xhttp-opts']['download-settings']['reuse-settings']['max-concurrency']);

        // Incompatible node filtering
        $this->assertFalse(ClashMeta::isSupported(['type' => 'vless', 'finalmask_tcp' => 'xmc']));
        $this->assertFalse(ClashMeta::isSupported(['type' => 'anytls', 'tls' => 2]));
        $this->assertFalse(ClashMeta::isSupported([
            'type' => 'vless', 'tls' => 2, 'tls_settings' => ['mldsa65Verify' => 'pqv-sig'],
        ]));
    }

    public function testSingboxVersionGatingPemEchAndStrictFiltering(): void
    {
        $this->assertFalse(Singbox::isSupported(['type' => 'vless', 'network' => 'xhttp']));
        $this->assertFalse(Singbox::isSupported(['type' => 'vless', 'encryption' => 'mlkem768x25519plus']));
        $this->assertFalse(Singbox::isSupported(['type' => 'vless', 'finalmask_tcp' => 'xmc']));
        $this->assertFalse(Singbox::isSupported(['type' => 'anytls', 'tls' => 2]));
        $this->assertFalse(Singbox::isSupported([
            'type' => 'vless', 'tls' => 2, 'tls_settings' => ['mldsa65Verify' => 'pqv-sig'],
        ]));
        $this->assertTrue(Singbox::isSupported(['type' => 'vless', 'network' => 'httpupgrade', 'tls' => 1]));

        $this->assertSame(['20000:30000', '443:443'], ServerNormalizer::singboxServerPorts('20000-30000,443'));
        $this->assertSame('20000-30000;443', ServerNormalizer::surgePortHopping('20000-30000,443'));

        $pem = ServerNormalizer::echConfigPemLines([
            'tls' => 1,
            'tls_settings' => ['ech' => 'custom', 'ech_config' => 'AEn+DQBFtest=='],
        ]);
        $this->assertSame([
            '-----BEGIN ECH CONFIGS-----',
            'AEn+DQBFtest==',
            '-----END ECH CONFIGS-----',
        ], $pem);

        // sing-box tls.ech and tls.utls are mutually exclusive on vless & anytls
        $sb = new Singbox($this->sampleUser(), [
            [
                'type' => 'vless', 'name' => 'VLESS-ECH', 'host' => 'v.example.com', 'port' => 443,
                'tls' => 1, 'network' => 'tcp',
                'tls_settings' => ['server_name' => 'v.example.com', 'ech' => 'custom', 'ech_config' => 'AEn+DQBFtest=='],
            ],
            [
                'type' => 'anytls', 'name' => 'AnyTLS-ECH', 'host' => 'a.example.com', 'port' => 443,
                'tls' => 1,
                'tls_settings' => ['server_name' => 'a.example.com', 'ech' => 'cloudflare'],
            ],
            [
                'type' => 'anytls', 'name' => 'AnyTLS-Plain', 'host' => 'a2.example.com', 'port' => 443,
                'tls' => 1,
                'tls_settings' => ['server_name' => 'a2.example.com'],
            ],
        ], ['version' => '1.14.6']);
        $buildProxies = new \ReflectionMethod($sb, 'buildProxies');
        if (PHP_VERSION_ID < 80100) {
            $buildProxies->setAccessible(true);
        }
        $proxies = array_column($buildProxies->invoke($sb), null, 'tag');

        $this->assertArrayHasKey('ech', $proxies['VLESS-ECH']['tls']);
        $this->assertArrayNotHasKey('utls', $proxies['VLESS-ECH']['tls']);
        $this->assertArrayHasKey('ech', $proxies['AnyTLS-ECH']['tls']);
        $this->assertArrayNotHasKey('utls', $proxies['AnyTLS-ECH']['tls']);
        $this->assertSame(2, $proxies['AnyTLS-ECH']['min_idle_session']);
        $this->assertSame('60s', $proxies['AnyTLS-ECH']['idle_session_timeout']);
        $this->assertArrayNotHasKey('ech', $proxies['AnyTLS-Plain']['tls']);
        $this->assertTrue($proxies['AnyTLS-Plain']['tls']['utls']['enabled']);

        // sing-box 1.14.6 Hy2 bbr_profile + SS udp_over_tcp + templates performance defaults
        $sbPerf = new Singbox($this->sampleUser(), [
            [
                'type' => 'hysteria2', 'name' => 'Hy2-BBR', 'host' => 'h.example.com', 'port' => '443', 'mport' => '20000-30000',
                'network_settings' => ['hop_interval' => 15, 'quic_params' => ['bbr_profile' => 'aggressive']],
            ],
            [
                'type' => 'shadowsocks', 'name' => 'SS-UoT', 'host' => 's.example.com', 'port' => 8388,
                'cipher' => '2022-blake3-aes-128-gcm', 'created_at' => 1700000000,
                'network_settings' => ['udp_over_tcp' => true, 'tfo' => true],
            ],
        ], ['version' => '1.14.6']);
        $perfProxies = array_column($buildProxies->invoke($sbPerf), null, 'tag');
        $this->assertSame('15s', $perfProxies['Hy2-BBR']['hop_interval']);
        $this->assertSame('aggressive', $perfProxies['Hy2-BBR']['bbr_profile']);
        $this->assertSame(['enabled' => true, 'version' => 2], $perfProxies['SS-UoT']['udp_over_tcp']);
        $this->assertTrue($perfProxies['SS-UoT']['tcp_fast_open']);

        $sbTemplate = json_decode(file_get_contents(dirname(__DIR__, 2) . '/resources/rules/default.sing-box.json'), true);
        $this->assertSame(1500, $sbTemplate['inbounds'][0]['mtu']);
        $this->assertSame('prefer_ipv4', $sbTemplate['dns']['strategy']);
        $this->assertSame('https', $sbTemplate['dns']['servers'][1]['type']);
        $this->assertTrue($sbTemplate['experimental']['cache_file']['store_rdrc']);
        foreach ($sbTemplate['route']['rule_set'] as $rs) {
            $this->assertSame('24h', $rs['update_interval'] ?? null);
        }
        $sbOldTemplate = json_decode(file_get_contents(dirname(__DIR__, 2) . '/resources/rules/default.sing-box.old.json'), true);
        foreach ($sbOldTemplate['route']['rule_set'] as $rs) {
            $this->assertSame('24h', $rs['update_interval'] ?? null);
        }

        $metaTemplate = file_get_contents(dirname(__DIR__, 2) . '/resources/rules/default.meta.yaml');
        $this->assertStringContainsString('tcp-concurrent: true', $metaTemplate);
        $this->assertStringContainsString('unified-delay: true', $metaTemplate);
        $this->assertStringContainsString('respect-rules: true', $metaTemplate);
        $this->assertStringContainsString('cache-algorithm: arc', $metaTemplate);
        $this->assertStringContainsString('geo-auto-update: true', $metaTemplate);
        $this->assertStringContainsString('geo-update-interval: 24', $metaTemplate);

        // ClashMeta template lookup MUST prefer all custom.* before any default.*
        $tmpRoot = sys_get_temp_dir() . '/lotus-clashmeta-tpl-' . bin2hex(random_bytes(6));
        mkdir($tmpRoot . '/resources/rules', 0700, true);
        try {
            file_put_contents($tmpRoot . '/resources/rules/default.clash.yaml', "proxies:\n");
            $this->assertSame($tmpRoot . '/resources/rules/default.clash.yaml', ClashMeta::resolveTemplatePath($tmpRoot));

            file_put_contents($tmpRoot . '/resources/rules/default.meta.yaml', "proxies:\n");
            $this->assertSame($tmpRoot . '/resources/rules/default.meta.yaml', ClashMeta::resolveTemplatePath($tmpRoot));

            // custom.clash.yaml MUST beat default.meta.yaml when custom.meta.yaml is absent
            file_put_contents($tmpRoot . '/resources/rules/custom.clash.yaml', "proxies:\n");
            $this->assertSame($tmpRoot . '/resources/rules/custom.clash.yaml', ClashMeta::resolveTemplatePath($tmpRoot));

            // custom.meta.yaml wins when present
            file_put_contents($tmpRoot . '/resources/rules/custom.meta.yaml', "proxies:\n");
            $this->assertSame($tmpRoot . '/resources/rules/custom.meta.yaml', ClashMeta::resolveTemplatePath($tmpRoot));
        } finally {
            foreach (['custom.meta.yaml', 'custom.clash.yaml', 'default.meta.yaml', 'default.clash.yaml'] as $f) {
                @unlink($tmpRoot . '/resources/rules/' . $f);
            }
            @rmdir($tmpRoot . '/resources/rules');
            @rmdir($tmpRoot . '/resources');
            @rmdir($tmpRoot);
        }

        $surgeTemplate = file_get_contents(dirname(__DIR__, 2) . '/resources/rules/default.surge.conf');
        $this->assertStringStartsWith('#!MANAGED-CONFIG $subs_link interval=86400', $surgeTemplate);
        $this->assertStringContainsString('network-framework = true', $surgeTemplate);
        $this->assertStringNotContainsString('unpkg.zhimg.com', $surgeTemplate);

        $surfboardTemplate = file_get_contents(dirname(__DIR__, 2) . '/resources/rules/default.surfboard.conf');
        $this->assertStringStartsWith('#!MANAGED-CONFIG $subs_link interval=86400', $surfboardTemplate);

        // Shadowrocket default template MUST start with #!MANAGED-CONFIG (required by Shadowrocket & bluegreen/verify.php)
        $srTemplate = file_get_contents(dirname(__DIR__, 2) . '/resources/rules/default.shadowrocket.conf');
        $this->assertNotFalse($srTemplate);
        $this->assertStringStartsWith('#!MANAGED-CONFIG $subs_link interval=86400', $srTemplate);
        $this->assertStringContainsString('fallback-dns-server', $srTemplate);

        // Shadowrocket TUIC alpn must emit a single token without breaking comma-separated INI lines
        $srTuic = Shadowrocket::buildTuic($this->sampleUser()['uuid'], [
            'type' => 'tuic', 'name' => 'TUIC-MultiALPN', 'host' => 't.example.com', 'port' => 443,
            'tls_settings' => ['server_name' => 't.example.com', 'alpn' => ['h3', 'h2']],
        ]);
        $this->assertStringContainsString(',alpn=h3,', $srTuic);
        $this->assertStringNotContainsString('alpn=h3,h2', $srTuic);
    }

    public function testSurgeLoonQxSurfboardAndUriBuilders(): void
    {
        $uuid = $this->sampleUser()['uuid'];

        // SS-2022 chacha20 + v2node http obfs
        $ssServer = [
            'type' => 'v2node', 'protocol' => 'shadowsocks', 'id' => 1,
            'name' => 'SS2022', 'host' => 'ss.example.com', 'port' => 8388,
            'cipher' => '2022-blake3-chacha20-poly1305',
            'network' => 'http', 'network_settings' => ['Host' => 'obfs.example.com', 'path' => '/h'],
            'created_at' => 1700000000,
        ];
        $surgeSs = Surge::buildShadowsocks($uuid, $ssServer);
        $this->assertStringContainsString('udp-relay=true', $surgeSs);
        $this->assertStringNotContainsString(',udp=true', $surgeSs);
        $this->assertStringContainsString('obfs=http,obfs-host=obfs.example.com,obfs-uri=/h', $surgeSs);

        $ssUri = Helper::buildUri($uuid, $ssServer);
        $this->assertStringContainsString('obfs=http', $ssUri);
        $this->assertStringNotContainsString('obfs=tls', $ssUri);

        // Surge VLESS REALITY must NOT include skip-cert-verify or ech-config
        $surgeVless = Surge::buildVless($uuid, $this->vlessRealityXhttpServer());
        $this->assertStringContainsString('reality-public-key=test-public-key', $surgeVless);
        $this->assertStringContainsString('xhttp=true', $surgeVless);
        $this->assertStringNotContainsString('skip-cert-verify', $surgeVless);
        $this->assertStringNotContainsString('ech-config', $surgeVless);
        $this->assertFalse(Surge::isSupported(['type' => 'vless', 'network' => 'grpc', 'flow' => 'xtls-rprx-vision']));

        // Loon VLESS must NOT include alterId=0; Trojan WS uses transport=ws
        $loonVless = Loon::buildVless($uuid, $this->vlessRealityXhttpServer());
        $this->assertStringNotContainsString('alterId=0', $loonVless);
        $this->assertStringContainsString('transport=xhttp', $loonVless);
        $this->assertStringContainsString('tls-profile=chrome', $loonVless);

        $loonTrojan = Loon::buildTrojan($uuid, [
            'type' => 'trojan', 'name' => 'TrojanWS', 'host' => 'tr.example.com', 'port' => 443,
            'network' => 'ws', 'network_settings' => ['path' => '/tr', 'headers' => ['Host' => 'tr.example.com']],
            'tls_settings' => ['server_name' => 'tr.example.com'],
        ]);
        $this->assertStringContainsString('transport=ws,path=/tr,host=tr.example.com', $loonTrojan);
        $this->assertStringNotContainsString('ws-path=', $loonTrojan);

        // Quantumult X supports AnyTLS + REALITY, filters Hysteria2/TUIC/XHTTP
        $qxAnytls = QuantumultX::buildAnytls($uuid, [
            'type' => 'anytls', 'name' => 'AnyTLS-R', 'host' => 'a.example.com', 'port' => 443,
            'tls' => 2,
            'tls_settings' => ['server_name' => 'apple.com', 'public_key' => 'any-pbk', 'short_id' => 'aa11'],
        ]);
        $this->assertStringContainsString('reality-base64-pubkey=any-pbk', $qxAnytls);
        $this->assertStringContainsString('reality-hex-shortid=aa11', $qxAnytls);
        $this->assertTrue(QuantumultX::isSupported(['type' => 'anytls', 'tls' => 2]));
        $this->assertFalse(QuantumultX::isSupported(['type' => 'hysteria2']));
        $this->assertFalse(QuantumultX::isSupported(['type' => 'tuic']));

        // Surfboard unlocks SS-2022 and supports VLESS/Hysteria2/TUIC
        $this->assertTrue(Surfboard::isSupported($ssServer));
        $this->assertFalse(Surfboard::isSupported($this->vlessRealityXhttpServer())); // VLESS encryption filtered
        $this->assertTrue(Surfboard::isSupported($this->vlessRealityXhttpServer(['encryption' => 'none'])));

        // Xray URI with finalmask fm= & pqv & spx; AnyTLS URI has no bogus type=tcp
        $xmcVless = $this->vlessRealityXhttpServer([
            'network' => 'tcp',
            'finalmask_tcp' => 'xmc',
            'finalmask_tcp_settings' => [
                'password' => 'xmc-strong-secret-password-1234',
                'hostname' => 'mail.example.com',
            ],
            'tls_settings' => [
                'server_name' => 'www.apple.com',
                'public_key' => 'test-public-key',
                'short_id' => '1234abcd',
                'spider_x' => '/spx',
                'mldsa65Verify' => 'pqv-verify-key',
                'fingerprint' => 'chrome',
            ],
        ]);
        $uriWithFm = Helper::buildUri($uuid, $xmcVless, ['include_finalmask' => true]);
        $this->assertStringContainsString('pqv=pqv-verify-key', $uriWithFm);
        $this->assertStringContainsString('spx=%2Fspx', $uriWithFm);
        $this->assertStringContainsString('fm=', $uriWithFm);
        $this->assertSame('', Helper::buildUri($uuid, $xmcVless, ['include_finalmask' => false]));

        $anytlsUri = Helper::buildUri($uuid, [
            'type' => 'anytls', 'name' => 'AnyTLS', 'host' => 'a.example.com', 'port' => 443,
            'tls_settings' => ['server_name' => 'a.example.com'],
        ]);
        $this->assertStringStartsWith('anytls://', $anytlsUri);
        $this->assertStringNotContainsString('type=tcp', $anytlsUri);
    }

    public function testServerNormalizerHopIntervalRangeAndValidation(): void
    {
        $this->assertSame(30, ServerNormalizer::hopInterval([]));
        $this->assertSame(30, ServerNormalizer::hopInterval(['hop_interval' => 30]));
        $this->assertSame(45, ServerNormalizer::hopInterval(['hop_interval' => '45']));
        $this->assertSame(5, ServerNormalizer::hopInterval(['hop_interval' => 2]));
        $this->assertSame('15-30', ServerNormalizer::hopInterval(['hop_interval' => '15-30']));
        $this->assertSame('10-25', ServerNormalizer::hopInterval(['network_settings' => ['hopInterval' => ' 10 - 25 ']]));
        $this->assertSame('5-12', ServerNormalizer::hopInterval(['hop_interval' => '2-12']));
        $this->assertSame(5, ServerNormalizer::hopInterval(['hop_interval' => '2-4']));

        // Abnormal / invalid values must safely fall back to default
        foreach (['0', '-5', '0-30', '30-15', '-5-15', '10-20-30', 'abc', '15s', ' '] as $bad) {
            $this->assertSame(30, ServerNormalizer::hopInterval(['hop_interval' => $bad], 30), "Failed fallback for: {$bad}");
        }

        // Single-integer clients (Singbox / Surge / Loon / Stash / Shadowrocket) get safe integer seconds
        $this->assertSame(15, ServerNormalizer::hopIntervalSeconds(['hop_interval' => '15-30']));
        $this->assertSame(20, ServerNormalizer::hopIntervalSeconds(['hop_interval' => 20]));

        $uuid = $this->sampleUser()['uuid'];
        $rangeHy2 = [
            'type' => 'hysteria2', 'name' => 'RangeHy2', 'host' => 'hy2.example.com',
            'port' => '30000-35000', 'mport' => '30000-35000',
            'network_settings' => ['hop_interval' => '15-30'],
        ];
        $sb = new Singbox($this->sampleUser(), [$rangeHy2], ['version' => '1.14.6']);
        $buildProxies = new \ReflectionMethod($sb, 'buildProxies');
        $proxies = array_column($buildProxies->invoke($sb), null, 'tag');
        $this->assertSame('15s', $proxies['RangeHy2']['hop_interval']);
        $this->assertStringContainsString('port-hopping-interval=15', Surge::buildHysteria($uuid, $rangeHy2));
        $this->assertStringContainsString('hop-interval=15', Loon::buildHysteria($uuid, $rangeHy2));
    }

    public function testStashVlessPqRealityXudpFlowGuardAndHysteriaV1Keys(): void
    {
        $uuid = $this->sampleUser()['uuid'];

        // VLESS + REALITY + TCP keeps flow, sets packet-encoding=xudp & support-x25519mlkem768=true
        $tcpReality = Stash::buildVless($uuid, [
            'type' => 'vless', 'name' => 'JP-Vision', 'host' => 'jp.example.com', 'port' => 443,
            'tls' => 2, 'flow' => 'xtls-rprx-vision', 'network' => 'tcp',
            'tls_settings' => ['server_name' => 'www.apple.com', 'public_key' => 'pbk-1', 'short_id' => 'sid1'],
        ]);
        $this->assertSame('xudp', $tcpReality['packet-encoding']);
        $this->assertSame('xtls-rprx-vision', $tcpReality['flow']);
        $this->assertTrue($tcpReality['reality-opts']['support-x25519mlkem768']);

        // Explicit support_x25519mlkem768=false is respected
        $pqDisabled = Stash::buildVless($uuid, [
            'type' => 'vless', 'name' => 'JP-NoPQ', 'host' => 'jp.example.com', 'port' => 443,
            'tls' => 2, 'network' => 'tcp',
            'tls_settings' => [
                'server_name' => 'www.apple.com', 'public_key' => 'pbk-1', 'short_id' => 'sid1',
                'support_x25519mlkem768' => false,
            ],
        ]);
        $this->assertArrayNotHasKey('support-x25519mlkem768', $pqDisabled['reality-opts']);

        // VLESS + XHTTP suppresses misconfigured flow and adds support-x25519mlkem768 on download-settings
        $xhttpReality = Stash::buildVless($uuid, $this->vlessRealityXhttpServer());
        $this->assertSame('xudp', $xhttpReality['packet-encoding']);
        $this->assertArrayNotHasKey('flow', $xhttpReality);
        $this->assertTrue($xhttpReality['reality-opts']['support-x25519mlkem768']);
        $this->assertTrue($xhttpReality['xhttp-opts']['download-settings']['reality-opts']['support-x25519mlkem768']);

        // Legacy Hysteria v1 uses stash.wiki auth-str / up-speed / down-speed keys
        $hy1 = Stash::buildHysteria($uuid, [
            'type' => 'hysteria', 'version' => 1, 'name' => 'Hy1', 'host' => 'hy1.example.com',
            'port' => 443, 'up_mbps' => 100, 'down_mbps' => 50,
        ]);
        $this->assertSame($uuid, $hy1['auth-str']);
        $this->assertArrayNotHasKey('auth_str', $hy1);
        $this->assertSame(50, $hy1['up-speed']);
        $this->assertSame(100, $hy1['down-speed']);
        $this->assertArrayNotHasKey('up', $hy1);
        $this->assertArrayNotHasKey('down', $hy1);
    }

    public function testShadowrocketVlessHysteria2ConfAndNodeListIsolation(): void
    {
        $uuid = $this->sampleUser()['uuid'];

        // buildVless uses udp-relay=true (never udp=true), sanitizes name, suppresses flow on xhttp
        $srVless = Shadowrocket::buildVless($uuid, [
            'type' => 'v2node', 'protocol' => 'vless', 'name' => 'JP,Node=1',
            'host' => 'jp.example.com', 'port' => 40055, 'tls' => 2,
            'flow' => 'xtls-rprx-vision', 'network' => 'tcp',
            'tls_settings' => [
                'server_name' => 'www.apple.com', 'public_key' => 'pbk-test',
                'short_id' => 'abcd1234', 'fingerprint' => 'chrome',
            ],
        ]);
        $this->assertStringStartsWith('JP-Node-1=vless,jp.example.com,40055,username=' . $uuid, $srVless);
        $this->assertStringContainsString('udp-relay=true', $srVless);
        $this->assertStringNotContainsString(',udp=true', $srVless);
        $this->assertStringContainsString('security=reality,pbk=pbk-test,sid=abcd1234,fp=chrome', $srVless);
        $this->assertStringContainsString('flow=xtls-rprx-vision', $srVless);

        $srVlessXhttp = Shadowrocket::buildVless($uuid, $this->vlessRealityXhttpServer());
        $this->assertStringContainsString('obfs=xhttp', $srVlessXhttp);
        $this->assertStringNotContainsString('flow=xtls-rprx-vision', $srVlessXhttp);

        // buildHysteria2 decouples QUIC fast-open from TCP tfo
        $hy2NoTfo = Shadowrocket::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'jp-hy2,test=1', 'host' => 'jp.example.com',
            'port' => '30000-35000', 'mport' => '30000-35000',
            'obfs' => 'salamander', 'obfs_password' => 'secret',
            'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
            'network_settings' => ['tfo' => false],
        ]);
        $this->assertStringStartsWith('jp-hy2-test-1=hysteria2,', $hy2NoTfo);
        $this->assertStringContainsString('hop-interval=30', $hy2NoTfo);
        $this->assertStringContainsString('fast-open=true', $hy2NoTfo);

        $hy2FastOpenOff = Shadowrocket::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'jp-hy2-off', 'host' => 'jp.example.com',
            'port' => 443, 'network_settings' => ['fast_open' => false, 'tfo' => true],
        ]);
        $this->assertStringNotContainsString('fast-open=true', $hy2FastOpenOff);

        // Shadowrocket ?list=1 URI builders include SR-only params while shared Helper remains 100% pure
        $vlessServer = [
            'type' => 'vless', 'name' => 'sg', 'host' => 'sg.example.com', 'port' => 40055,
            'tls' => 2, 'flow' => 'xtls-rprx-vision', 'network' => 'tcp',
            'tls_settings' => ['server_name' => 'www.apple.com', 'public_key' => 'pbk-sg', 'short_id' => '1122'],
        ];
        $sharedVlessUri = Helper::buildVlessUri($uuid, $vlessServer);
        $this->assertStringNotContainsString('tfo=', $sharedVlessUri);
        $this->assertStringNotContainsString('udp=', $sharedVlessUri);
        $this->assertStringNotContainsString('peer=', $sharedVlessUri);

        $srVlessUri = Shadowrocket::buildVlessUri($uuid, $vlessServer);
        $this->assertStringContainsString('tfo=1', $srVlessUri);
        $this->assertStringContainsString('udp=1', $srVlessUri);
        $this->assertStringContainsString('peer=www.apple.com', $srVlessUri);
        $this->assertStringEndsWith("#sg\r\n", $srVlessUri);

        $hy2Server = [
            'type' => 'hysteria2', 'name' => 'jp-hy2', 'host' => 'jp.example.com',
            'port' => '30000-35000', 'mport' => '30000-35000',
            'obfs' => 'salamander', 'obfs_password' => 'secret',
            'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
            'network_settings' => ['hop_interval' => '15-30'],
        ];
        $sharedHy2Uri = Helper::buildHysteria2Uri($uuid, $hy2Server);
        $this->assertStringNotContainsString('fast-open=', $sharedHy2Uri);
        $this->assertStringContainsString('upmbps=50', $sharedHy2Uri);
        $this->assertStringContainsString('downmbps=100', $sharedHy2Uri);
        $this->assertStringContainsString('hop_interval=15', $sharedHy2Uri);

        $srHy2Uri = Shadowrocket::buildHysteria2Uri($uuid, $hy2Server);
        $this->assertStringContainsString('upmbps=50', $srHy2Uri);
        $this->assertStringContainsString('downmbps=100', $srHy2Uri);
        $this->assertStringContainsString('hop-interval=15', $srHy2Uri);
        $this->assertStringNotContainsString('hop_interval=', $srHy2Uri);
        $this->assertSame(1, substr_count($srHy2Uri, 'upmbps='));
        $this->assertSame(1, substr_count($srHy2Uri, 'downmbps='));
        $this->assertStringContainsString('fast-open=1', $srHy2Uri);
        $this->assertStringContainsString('mport=30000-35000', $srHy2Uri);
        $this->assertStringEndsWith("#jp-hy2\r\n", $srHy2Uri);
    }

    public function testClashClashMetaStashAndShadowrocketEndToEndHandle(): void
    {
        $tmpRoot = sys_get_temp_dir() . '/lotus-e2e-proto-' . bin2hex(random_bytes(6));
        mkdir($tmpRoot . '/resources/rules', 0700, true);
        $prevHttpHost = $_SERVER['HTTP_HOST'] ?? null;

        $app = new \Illuminate\Foundation\Application($tmpRoot);
        $app->instance('config', new \Illuminate\Config\Repository([
            'v2board' => [
                'app_name' => 'Panel, Test=1',
                'app_url' => 'https://panel.example.com',
                'subscribe_url' => 'https://sub.example.com',
                'show_subscribe_method' => 0,
            ],
        ]));
        $responseFactory = \Mockery::mock(\Illuminate\Contracts\Routing\ResponseFactory::class);
        $responseFactory->shouldReceive('make')->andReturnUsing(function ($body, $status = 200, $headers = []) {
            return new \Illuminate\Http\Response($body, $status, $headers);
        });
        $app->instance(\Illuminate\Contracts\Routing\ResponseFactory::class, $responseFactory);
        $app->instance('request', \Illuminate\Http\Request::create('/api/v1/client/subscribe'));
        \Illuminate\Support\Facades\Facade::clearResolvedInstances();
        \Illuminate\Support\Facades\Facade::setFacadeApplication($app);

        try {
            $clashTpl = \Symfony\Component\Yaml\Yaml::dump([
                'mixed-port' => 7890,
                'mode' => 'rule',
                'proxies' => null,
                'proxy-groups' => [
                    ['name' => '$app_name', 'type' => 'select', 'proxies' => ['🚀 节点选择', '♻️ 自动选择', '🔯 故障转移']],
                    ['name' => '♻️ 自动选择', 'type' => 'url-test', 'proxies' => [], 'url' => 'https://www.gstatic.com/generate_204', 'interval' => 300],
                    ['name' => '🔯 故障转移', 'type' => 'fallback', 'proxies' => [], 'url' => 'https://www.gstatic.com/generate_204', 'interval' => 300],
                    ['name' => '🚀 节点选择', 'type' => 'select', 'proxies' => ['🚀 手动切换', '♻️ 自动选择', '🔯 故障转移']],
                    ['name' => '🚀 手动切换', 'type' => 'select', 'proxies' => []],
                    ['name' => '🇺🇸 美国节点', 'type' => 'select', 'proxies' => ['/(?i)us-cn2/', '/(?i)(^|[^a-z])us([^a-z]|$)|美国/', '🚀 节点选择']],
                    ['name' => '🇨🇳 国内', 'type' => 'select', 'proxies' => ['DIRECT', 'REJECT']],
                    ['name' => '🛑 广告拦截', 'type' => 'select', 'proxies' => ['REJECT', 'DIRECT']],
                ],
                'rules' => [
                    'DOMAIN-SUFFIX,local,DIRECT',
                    'MATCH,🚀 节点选择',
                ],
            ], 6);
            foreach (['custom.clash.yaml', 'custom.meta.yaml', 'custom.stash.yaml'] as $tplName) {
                file_put_contents($tmpRoot . '/resources/rules/' . $tplName, $clashTpl);
            }
            copy(
                dirname(__DIR__, 2) . '/resources/rules/default.shadowrocket.conf',
                $tmpRoot . '/resources/rules/default.shadowrocket.conf'
            );

            // Simulate the 6 production node shapes (5x VLESS-Reality + 1x Hysteria2) using RFC 5737/2606 placeholders
            $prodServers = [
                ['type' => 'v2node', 'protocol' => 'vless', 'name' => 'sg', 'host' => 'sg.example.com', 'port' => 40055, 'tls' => 2, 'flow' => 'xtls-rprx-vision', 'network' => 'tcp', 'tls_settings' => ['server_name' => 'www.apple.com', 'public_key' => 'pbk-sg', 'short_id' => '1122']],
                ['type' => 'v2node', 'protocol' => 'vless', 'name' => 'jp', 'host' => 'jp.example.com', 'port' => 40055, 'tls' => 2, 'flow' => 'xtls-rprx-vision', 'network' => 'tcp', 'tls_settings' => ['server_name' => 'www.apple.com', 'public_key' => 'pbk-jp', 'short_id' => '2233']],
                ['type' => 'v2node', 'protocol' => 'vless', 'name' => '日本', 'host' => 'ddns.example.com', 'port' => 30019, 'tls' => 2, 'flow' => 'xtls-rprx-vision', 'network' => 'tcp', 'tls_settings' => ['server_name' => 'www.apple.com', 'public_key' => 'pbk-ddns', 'short_id' => '3344']],
                ['type' => 'v2node', 'protocol' => 'vless', 'name' => 'us-isp', 'host' => '192.0.2.10', 'port' => 40055, 'tls' => 2, 'flow' => 'xtls-rprx-vision', 'network' => 'tcp', 'tls_settings' => ['server_name' => 'www.apple.com', 'public_key' => 'pbk-isp', 'short_id' => '4455']],
                ['type' => 'v2node', 'protocol' => 'vless', 'name' => 'us-cn2', 'host' => '192.0.2.11', 'port' => 40055, 'tls' => 2, 'flow' => 'xtls-rprx-vision', 'network' => 'tcp', 'tls_settings' => ['server_name' => 'www.apple.com', 'public_key' => 'pbk-cn2', 'short_id' => '5566']],
                ['type' => 'v2node', 'protocol' => 'hysteria2', 'name' => 'jp-hy2', 'host' => '192.0.2.12', 'port' => '30000-35000', 'mport' => '30000-35000', 'obfs' => 'salamander', 'obfs_password' => 'secret', 'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50],
            ];
            $user = $this->sampleUser();

            // 1) flag=clash (Clash.php) MUST output all 6 active nodes & never inject into AdBlock/CN
            $clashYaml = (new Clash($user, $prodServers))->handle()->getContent();
            $clashCfg = \Symfony\Component\Yaml\Yaml::parse($clashYaml);
            $this->assertCount(6, $clashCfg['proxies']);
            $clashGroups = array_column($clashCfg['proxy-groups'], null, 'name');
            $this->assertSame(['REJECT', 'DIRECT'], $clashGroups['🛑 广告拦截']['proxies']);
            $this->assertSame(['DIRECT', 'REJECT'], $clashGroups['🇨🇳 国内']['proxies']);
            $this->assertSame(['us-cn2', 'us-isp', '🚀 节点选择'], $clashGroups['🇺🇸 美国节点']['proxies']);
            $this->assertContains('jp-hy2', $clashGroups['🚀 手动切换']['proxies']);

            // 2) flag=clash with 0 servers must cascade-prune empty groups & rewrite MATCH without dangling refs
            $clashEmptyCfg = \Symfony\Component\Yaml\Yaml::parse((new Clash($user, []))->handle()->getContent());
            $this->assertSame([], $clashEmptyCfg['proxies']);
            $emptyGroupNames = array_column($clashEmptyCfg['proxy-groups'], 'name');
            $this->assertSame(['🇨🇳 国内', '🛑 广告拦截'], $emptyGroupNames);
            $this->assertSame(['DOMAIN-SUFFIX,local,DIRECT', 'MATCH,DIRECT'], $clashEmptyCfg['rules']);

            // 3) ClashMeta & Stash skip pure REJECT/DIRECT groups and Stash uses `auth` on jp-hy2
            $metaCfg = \Symfony\Component\Yaml\Yaml::parse((new ClashMeta($user, $prodServers))->handle()->getContent());
            $metaGroups = array_column($metaCfg['proxy-groups'], null, 'name');
            $this->assertSame(['REJECT', 'DIRECT'], $metaGroups['🛑 广告拦截']['proxies']);
            $this->assertSame(['DIRECT', 'REJECT'], $metaGroups['🇨🇳 国内']['proxies']);
            $this->assertSame(['us-cn2', 'us-isp', '🚀 节点选择'], $metaGroups['🇺🇸 美国节点']['proxies']);

            $stashCfg = \Symfony\Component\Yaml\Yaml::parse((new Stash($user, $prodServers))->handle()->getContent());
            $stashGroups = array_column($stashCfg['proxy-groups'], null, 'name');
            $this->assertSame(['REJECT', 'DIRECT'], $stashGroups['🛑 广告拦截']['proxies']);
            $this->assertSame(['DIRECT', 'REJECT'], $stashGroups['🇨🇳 国内']['proxies']);
            $this->assertSame(['us-cn2', 'us-isp', '🚀 节点选择'], $stashGroups['🇺🇸 美国节点']['proxies']);
            $stashProxies = array_column($stashCfg['proxies'], null, 'name');
            $this->assertSame($user['uuid'], $stashProxies['jp-hy2']['auth']);
            $this->assertArrayNotHasKey('password', $stashProxies['jp-hy2']);
            $this->assertTrue($stashProxies['sg']['reality-opts']['support-x25519mlkem768']);
            $this->assertSame('xudp', $stashProxies['sg']['packet-encoding']);

            // 4) Shadowrocket .conf: sanitized app_name/node names, valid subs_domain, and clean 0-node fallback
            $_SERVER['HTTP_HOST'] = 'panel.example.com:443';
            $srServers = $prodServers;
            $srServers[0]['name'] = 'sg,1=test';
            $srConf = (new Shadowrocket($user, $srServers))->handle()->getContent();
            $this->assertStringStartsWith('#!MANAGED-CONFIG ', $srConf);
            $this->assertStringContainsString('Panel- Test-1 = select,', $srConf);
            $this->assertStringContainsString('sg-1-test=vless,', $srConf);
            $this->assertStringContainsString('DOMAIN,panel.example.com,DIRECT', $srConf);
            $this->assertStringNotContainsString(',udp=true', $srConf);
            $this->assertStringContainsString('hop-interval=30', $srConf);

            // Empty subs_domain must NOT emit DOMAIN,,DIRECT; 0 nodes must NOT point url-test/fallback to DIRECT
            unset($_SERVER['HTTP_HOST']);
            $app['config']->set('v2board.subscribe_url', '');
            $app->instance('url', new class {
                public function to($path) { return $path; }
            });
            $srEmptyConf = (new Shadowrocket($user, []))->handle()->getContent();
            $this->assertStringNotContainsString('DOMAIN,,DIRECT', $srEmptyConf);
            $this->assertStringNotContainsString('url-test, DIRECT', $srEmptyConf);
            $this->assertStringNotContainsString('♻️ 自动选择 = url-test', $srEmptyConf);
            $this->assertStringContainsString('🚀 节点选择 = select, DIRECT', $srEmptyConf);
            $this->assertStringContainsString('Panel- Test-1 = select, 🚀 节点选择', $srEmptyConf);

            // 4b) Shadowrocket custom.shadowrocket.conf regex proxy-group filtering (us-cn2 prioritized before us-isp)
            $srRegexTpl = file_get_contents($tmpRoot . '/resources/rules/default.shadowrocket.conf');
            $srRegexTpl = str_replace(
                "🚀 节点选择 = select, ♻️ 自动选择, \$proxy_group",
                "🚀 节点选择 = select, ♻️ 自动选择, \$proxy_group\n🇺🇸 美国节点 = select, /(?i)us-cn2/, /(?i)(^|[^a-z])us([^a-z]|$)|美国/, 🚀 节点选择",
                $srRegexTpl
            );
            file_put_contents($tmpRoot . '/resources/rules/custom.shadowrocket.conf', $srRegexTpl);
            $srRegexConf = (new Shadowrocket($user, $prodServers))->handle()->getContent();
            $this->assertStringContainsString('🇺🇸 美国节点 = select, us-cn2, us-isp, 🚀 节点选择', $srRegexConf);
            $this->assertStringNotContainsString('/(?i)us-cn2/', $srRegexConf);
            $srRegexEmptyConf = (new Shadowrocket($user, []))->handle()->getContent();
            $this->assertStringContainsString('🇺🇸 美国节点 = select, 🚀 节点选择', $srRegexEmptyConf);
            $this->assertStringNotContainsString('/(?i)us-cn2/', $srRegexEmptyConf);
            unlink($tmpRoot . '/resources/rules/custom.shadowrocket.conf');

            // 5) Shadowrocket ?list=1 node list mode
            $app->instance('request', \Illuminate\Http\Request::create('/api/v1/client/subscribe?list=1'));
            $srListRaw = base64_decode((new Shadowrocket($user, $prodServers))->handle()->getContent(), true);
            $this->assertNotFalse($srListRaw);
            $this->assertStringContainsString('STATUS=', $srListRaw);
            $this->assertStringContainsString('vless://', $srListRaw);
            $this->assertStringContainsString('tfo=1&udp=1&peer=www.apple.com#sg', $srListRaw);
            $this->assertStringContainsString('hysteria2://', $srListRaw);
            $this->assertStringContainsString('upmbps=50&downmbps=100&hop-interval=30&fast-open=1#jp-hy2', $srListRaw);
        } finally {
            if ($prevHttpHost === null) {
                unset($_SERVER['HTTP_HOST']);
            } else {
                $_SERVER['HTTP_HOST'] = $prevHttpHost;
            }
            \Mockery::close();
            (new \Illuminate\Filesystem\Filesystem())->deleteDirectory($tmpRoot);
            \Illuminate\Support\Facades\Facade::clearResolvedInstances();
            \Illuminate\Support\Facades\Facade::setFacadeApplication(null);
            \Illuminate\Foundation\Application::setInstance(null);
        }
    }

    public function testDefaultRuleTemplatesCompliance(): void
    {
        $rulesDir = dirname(__DIR__, 2) . '/resources/rules';

        // default.meta.yaml: no deprecated global-client-fingerprint
        $metaRaw = file_get_contents($rulesDir . '/default.meta.yaml');
        $this->assertStringNotContainsString('global-client-fingerprint', $metaRaw);
        $metaCfg = \Symfony\Component\Yaml\Yaml::parse($metaRaw);
        $this->assertIsArray($metaCfg);

        // default.stash.yaml: valid Stash DNS config (no follow-rules typo, no overseas fallback/geosite)
        $stashRaw = file_get_contents($rulesDir . '/default.stash.yaml');
        $this->assertStringNotContainsString('follow-rules', $stashRaw);
        $stashCfg = \Symfony\Component\Yaml\Yaml::parse($stashRaw);
        $this->assertSame('silent', $stashCfg['log-level']);
        $this->assertSame('fake-ip', $stashCfg['dns']['enhanced-mode']);
        $this->assertFalse($stashCfg['dns']['follow-rule']);
        $this->assertContains('*.local', $stashCfg['dns']['fake-ip-filter']);
        $this->assertContains('*.coredevice.local', $stashCfg['dns']['fake-ip-filter']);
        $this->assertArrayNotHasKey('fallback', $stashCfg['dns']);
        $this->assertArrayNotHasKey('fallback-filter', $stashCfg['dns']);

        // default.shadowrocket.conf: domestic DoH + domestic fallback, 198.18.0.0/15 only in skip-proxy, clash-sr .list URLs
        $srRaw = file_get_contents($rulesDir . '/default.shadowrocket.conf');
        $this->assertStringStartsWith('#!MANAGED-CONFIG $subs_link interval=86400', $srRaw);
        $this->assertStringContainsString('dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query', $srRaw);
        $this->assertStringContainsString('fallback-dns-server = 223.5.5.5, 119.29.29.29', $srRaw);
        $this->assertStringNotContainsString('1.1.1.1', $srRaw);
        $this->assertStringNotContainsString('8.8.8.8', $srRaw);
        $this->assertStringContainsString('block-quic = all-proxy', $srRaw);
        $this->assertStringContainsString('*.coredevice.local', $srRaw);
        $this->assertStringNotContainsString('reject.yaml', $srRaw);
        $this->assertStringContainsString('https://rules.996icu.wiki/clash-sr/', $srRaw);
        $this->assertStringContainsString('🛑 广告拦截 = select, REJECT, DIRECT', $srRaw);

        // 198.18.0.0/15 MUST be in skip-proxy and NEVER in bypass-tun
        $this->assertSame(1, preg_match('/^skip-proxy\s*=\s*(.+)$/m', $srRaw, $skipMatch));
        $this->assertStringContainsString('198.18.0.0/15', $skipMatch[1]);
        $this->assertSame(1, preg_match('/^bypass-tun\s*=\s*(.+)$/m', $srRaw, $tunMatch));
        $this->assertStringNotContainsString('198.18.0.0/15', $tunMatch[1]);
        $this->assertStringContainsString('192.0.0.0/24', $tunMatch[1]);

        // No RULE-SET line may carry an invalid 4th `,no-resolve` argument
        $this->assertSame(0, preg_match('/^RULE-SET,[^,\r\n]+,[^,\r\n]+,no-resolve/mi', $srRaw));

        // default.surge.conf: hardened loopback listeners & no weak surgepasswd controller
        $surgeRaw = file_get_contents($rulesDir . '/default.surge.conf');
        $this->assertStringContainsString('allow-wifi-access = false', $surgeRaw);
        $this->assertStringContainsString('http-listen = 127.0.0.1:6152', $surgeRaw);
        $this->assertStringContainsString('socks5-listen = 127.0.0.1:6153', $surgeRaw);
        $this->assertStringNotContainsString('surgepasswd', $surgeRaw);
        $this->assertStringNotContainsString('0.0.0.0:6152', $surgeRaw);
        $this->assertStringNotContainsString('0.0.0.0:6153', $surgeRaw);
        $this->assertStringNotContainsString('0.0.0.0:6170', $surgeRaw);

        // default.sing-box.json & default.sing-box.old.json: no passwordless clash_api, ULA IPv6, direct mirror rulesets
        foreach (['default.sing-box.json', 'default.sing-box.old.json'] as $sbFile) {
            $sbCfg = json_decode(file_get_contents($rulesDir . '/' . $sbFile), true);
            $this->assertIsArray($sbCfg, "Valid JSON: {$sbFile}");
            $this->assertArrayNotHasKey('external_controller', $sbCfg['experimental']['clash_api'] ?? []);
            $this->assertArrayNotHasKey('secret', $sbCfg['experimental']['clash_api'] ?? []);
            $this->assertContains('fdfe:dcba:9876::1/126', $sbCfg['inbounds'][0]['address']);
            $this->assertNotContains('2001:0470:f9da:fdfa::1/64', $sbCfg['inbounds'][0]['address']);
            foreach ($sbCfg['route']['rule_set'] as $rs) {
                $this->assertStringNotContainsString('raw.githubusercontent.com', $rs['url']);
                $this->assertStringStartsWith('https://cdn.jsdelivr.net/', $rs['url']);
                $this->assertNotSame('节点选择', $rs['download_detour']);
            }
        }
    }

    public function testLoonSurfboardSingboxOldHysteria2AndSingboxMirror(): void
    {
        $uuid = $this->sampleUser()['uuid'];
        $hy2 = [
            'type' => 'v2node', 'protocol' => 'hysteria2', 'name' => 'jp,hy2=1',
            'host' => 'jp.example.com', 'port' => '30000-35000', 'mport' => '30000-35000',
            'obfs' => 'salamander', 'obfs_password' => 'p@ss,word=1',
            'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
            'network_settings' => ['hop_interval' => '15-30'],
        ];

        // Loon: sanitized name, quoted salamander-password, download-bandwidth=100 AND upload-bandwidth=50
        $loonLine = Loon::buildHysteria($uuid, $hy2);
        $this->assertStringStartsWith('jp-hy2-1=Hysteria2,', $loonLine);
        $this->assertStringContainsString('salamander-password="p@ss,word=1"', $loonLine);
        $this->assertStringContainsString('download-bandwidth=100', $loonLine);
        $this->assertStringContainsString('upload-bandwidth=50', $loonLine);
        $this->assertStringContainsString('hop-interval=15', $loonLine);

        // Surfboard: sanitized name, port-hopping + port-hopping-interval=15
        $surfLine = Surfboard::buildHysteria($uuid, $hy2);
        $this->assertStringStartsWith('jp-hy2-1=hysteria2,', $surfLine);
        $this->assertStringContainsString('port-hopping=30000-35000', $surfLine);
        $this->assertStringContainsString('port-hopping-interval=15', $surfLine);

        // SingboxOld: Hy2 server_ports + hop_interval + up_mbps/down_mbps
        $sbOld = new SingboxOld($this->sampleUser(), [$hy2]);
        $buildOld = new \ReflectionMethod($sbOld, 'buildProxies');
        $oldProxies = $buildOld->invoke($sbOld);
        $this->assertCount(1, $oldProxies);
        $this->assertSame(['30000:35000'], $oldProxies[0]['server_ports']);
        $this->assertSame('15s', $oldProxies[0]['hop_interval']);
        $this->assertSame(50, $oldProxies[0]['up_mbps']);
        $this->assertSame(100, $oldProxies[0]['down_mbps']);
        $this->assertArrayNotHasKey('server_port', $oldProxies[0]);

        // Singbox::applyRulesetMirror rewrites .srs URLs when v2board.singbox_ruleset_base_url is configured
        $app = new \Illuminate\Foundation\Application(dirname(__DIR__, 2));
        $app->instance('config', new \Illuminate\Config\Repository([
            'v2board' => ['singbox_ruleset_base_url' => 'https://rules.996icu.wiki/sing-box/'],
        ]));
        \Illuminate\Support\Facades\Facade::clearResolvedInstances();
        \Illuminate\Support\Facades\Facade::setFacadeApplication($app);
        \Illuminate\Foundation\Application::setInstance($app);
        try {
            $sb = new Singbox($this->sampleUser(), [$hy2], ['version' => '1.12.0']);
            $loadCfg = new \ReflectionMethod($sb, 'loadConfig');
            $cfgProp = new \ReflectionProperty($sb, 'config');
            $cfgProp->setValue($sb, $loadCfg->invoke($sb));
            (new \ReflectionMethod($sb, 'applyRulesetMirror'))->invoke($sb);
            $mirrored = $cfgProp->getValue($sb);
            foreach ($mirrored['route']['rule_set'] as $rs) {
                $this->assertStringStartsWith('https://rules.996icu.wiki/sing-box/', $rs['url']);
                $this->assertStringEndsWith('.srs', $rs['url']);
            }
        } finally {
            \Illuminate\Support\Facades\Facade::clearResolvedInstances();
            \Illuminate\Support\Facades\Facade::setFacadeApplication(null);
            \Illuminate\Foundation\Application::setInstance(null);
        }
    }
}
