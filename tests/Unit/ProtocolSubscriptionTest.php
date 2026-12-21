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
            'network_settings' => ['hop_interval' => 15, 'cwnd' => 64, 'tfo' => true],
        ]);
        $this->assertSame(15, $hy2Tuned['hop-interval']);
        $this->assertSame(64, $hy2Tuned['cwnd']);
        $this->assertTrue($hy2Tuned['fast-open']);

        // Stash mirrors AnyTLS warm pool & TUIC heartbeat & Hy2 cwnd
        $stashAny = Stash::buildAnyTLS($uuid, ['type' => 'anytls', 'name' => 'S-Any', 'host' => 'a.com', 'port' => 443]);
        $this->assertSame(2, $stashAny['min-idle-session']);
        $this->assertSame(60, $stashAny['idle-session-timeout']);
        $stashTuic = Stash::buildTuic($uuid, ['type' => 'tuic', 'name' => 'S-Tuic', 'host' => 't.com', 'port' => 443]);
        $this->assertSame(10000, $stashTuic['heartbeat-interval']);

        // Stash & Shadowrocket Hysteria2 bandwidth (up/down Brutal) + port hopping + obfs
        $stashHy2 = Stash::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'S-Hy2', 'host' => 'hy2.example.com',
            'port' => '30000-35000', 'mport' => '30000-35000',
            'obfs' => 'salamander', 'obfs_password' => 'secret',
            'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
            'network_settings' => ['hop_interval' => 30, 'tfo' => true],
        ]);
        $this->assertSame(30000, $stashHy2['port']);
        $this->assertSame('30000-35000', $stashHy2['ports']);
        $this->assertSame(30, $stashHy2['hop-interval']);
        $this->assertSame(50, $stashHy2['up-speed']);
        $this->assertSame(100, $stashHy2['down-speed']);
        $this->assertTrue($stashHy2['fast-open']);

        $srHy2 = Shadowrocket::buildHysteria2($uuid, [
            'type' => 'hysteria2', 'name' => 'SR-Hy2', 'host' => 'hy2.example.com',
            'port' => '30000-35000', 'mport' => '30000-35000',
            'obfs' => 'salamander', 'obfs_password' => 'secret',
            'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
            'network_settings' => ['tfo' => true],
        ]);
        $this->assertStringContainsString('mport=30000-35000', $srHy2);
        $this->assertStringContainsString('download-bandwidth=100', $srHy2);
        $this->assertStringContainsString('upload-bandwidth=50', $srHy2);
        $this->assertStringContainsString('fast-open=true', $srHy2);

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
}
