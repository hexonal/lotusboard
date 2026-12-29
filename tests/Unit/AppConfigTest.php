<?php

namespace Tests\Unit;

use App\Http\Controllers\V1\Client\AppController;
use App\Models\User;
use App\Services\ServerService;
use Illuminate\Config\Repository;
use Illuminate\Contracts\Routing\ResponseFactory;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Facade;
use Mockery;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

class AppConfigTest extends TestCase
{
    private $app;
    private $root;
    private $servers;

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = sys_get_temp_dir() . '/lotus-app-config-' . bin2hex(random_bytes(8));
        mkdir($this->root . '/resources/rules', 0700, true);
        $this->app = new Application($this->root);
        $this->app->instance('config', new Repository(['v2board' => ['app_name' => 'Panel: "App"']]));
        $this->app->instance('files', new Filesystem());
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($this->app);

        $this->servers = Mockery::mock(ServerService::class);
        $this->app->instance(ServerService::class, $this->servers);
        $response = Mockery::mock(ResponseFactory::class);
        $response->shouldReceive('make')->andReturnUsing(function ($body, $status, $headers) {
            return new Response($body, $status, $headers);
        });
        $this->app->instance(ResponseFactory::class, $response);
        $this->writeTemplate('custom.app.clash.yaml');
    }

    protected function tearDown(): void
    {
        try {
            Mockery::close();
        } finally {
            (new Filesystem())->deleteDirectory($this->root);
            Facade::clearResolvedInstances();
            Facade::setFacadeApplication(null);
            Application::setInstance(null);
            parent::tearDown();
        }
    }

    private function writeTemplate($name)
    {
        file_put_contents($this->root . '/resources/rules/' . $name, Yaml::dump([
            'proxies' => null,
            'proxy-groups' => [
                ['name' => '$app_name', 'type' => 'select', 'proxies' => ['Nodes']],
                ['name' => 'Nodes', 'type' => 'select', 'proxies' => null],
            ],
            'rule-providers' => ['Local' => ['type' => 'inline', 'behavior' => 'ipcidr', 'payload' => ['10.0.0.0/8']]],
            'rules' => ['RULE-SET,Local,DIRECT', 'MATCH,Nodes'],
        ], 8));
    }

    private function user(array $overrides = [])
    {
        return (new User())->setRawAttributes(array_merge([
            'uuid' => '00000000-0000-4000-8000-000000000001',
            'banned' => 0, 'u' => 0, 'd' => 0, 'transfer_enable' => 1000,
            'expired_at' => time() + 3600,
        ], $overrides));
    }

    private function server($type, array $overrides = [])
    {
        return array_merge([
            'type' => $type, 'name' => $type . '-node', 'host' => '192.0.2.1',
            'port' => 443, 'tls' => 2, 'flow' => 'xtls-rprx-vision',
            'network' => 'tcp', 'network_settings' => [],
            'tls_settings' => [
                'server_name' => 'www.apple.com', 'public_key' => 'test-public-key',
                'short_id' => '1234567812345678', 'fingerprint' => 'chrome',
                'private_key' => 'must-not-be-emitted',
            ],
        ], $overrides);
    }

    private function getConfig(User $user)
    {
        $request = Request::create('/api/v1/client/app/getConfig');
        $request->merge(['user' => $user]);
        $response = (new AppController())->getConfig($request);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('text/yaml', $response->headers->get('Content-Type'));
        $this->assertStringNotContainsString('must-not-be-emitted', $response->getContent());
        return Yaml::parse($response->getContent());
    }

    /** @dataProvider vlessTypes */
    public function testVlessRealityNodesAreIncludedInConfigAndGroups($type, $protocol)
    {
        $user = $this->user();
        $this->servers->shouldReceive('getAvailableServers')->once()->with($user)
            ->andReturn([$this->server($type, ['protocol' => $protocol])]);

        $config = $this->getConfig($user);
        $this->assertCount(1, $config['proxies']);
        $node = $config['proxies'][0];
        $this->assertSame('vless', $node['type']);
        $this->assertSame($user->uuid, $node['uuid']);
        $this->assertTrue($node['tls']);
        $this->assertSame('xtls-rprx-vision', $node['flow']);
        $this->assertSame('www.apple.com', $node['servername']);
        $this->assertSame('chrome', $node['client-fingerprint']);
        $this->assertSame([
            'public-key' => 'test-public-key',
            'short-id' => '1234567812345678',
            'support-x25519mlkem768' => true,
        ], $node['reality-opts']);
        $this->assertContains($node['name'], $config['proxy-groups'][0]['proxies']);
        $this->assertSame([$node['name']], $config['proxy-groups'][1]['proxies']);
        $this->assertSame('Panel: "App"', $config['proxy-groups'][0]['name']);
        $this->assertSame(['RULE-SET,Local,DIRECT', 'MATCH,Nodes'], $config['rules']);
        $this->assertArrayHasKey('Local', $config['rule-providers']);
    }

    public function vlessTypes(): array
    {
        return [['vless', null], ['v2node', 'vless']];
    }

    public function testExistingProtocolsAndUnsupportedCipherFilteringArePreserved()
    {
        $user = $this->user();
        $this->servers->shouldReceive('getAvailableServers')->once()->with($user)->andReturn([
            $this->server('shadowsocks', ['cipher' => 'aes-128-gcm']),
            $this->server('vmess', ['tls' => 0]),
            $this->server('trojan'),
            $this->server('v2node', ['protocol' => 'vmess', 'tls' => 0]),
            $this->server('shadowsocks', ['name' => 'unsupported-ss', 'cipher' => 'unsupported']),
        ]);
        $config = $this->getConfig($user);
        $this->assertSame(['ss', 'vmess', 'trojan', 'vmess'], array_column($config['proxies'], 'type'));
        $this->assertNotContains('unsupported-ss', $config['proxy-groups'][1]['proxies']);
    }

    /** @dataProvider unavailableUsers */
    public function testIneligibleUsersCannotReceiveNodes(array $overrides)
    {
        $this->servers->shouldNotReceive('getAvailableServers');
        $request = Request::create('/api/v1/client/app/getConfig');
        $request->merge(['user' => $this->user($overrides)]);
        $response = (new AppController())->getConfig($request);
        $this->assertSame(200, $response->getStatusCode());
        $rawYaml = $response->getContent();
        // Empty sequences must dump as [] (not {}) via Yaml::DUMP_EMPTY_ARRAY_AS_SEQUENCE
        $this->assertStringContainsString('proxies: []', $rawYaml);
        $this->assertStringContainsString('proxy-groups: []', $rawYaml);

        $config = Yaml::parse($rawYaml);
        $this->assertSame([], $config['proxies']);
        $this->assertSame([], $config['proxy-groups']);
        $this->assertSame(['RULE-SET,Local,DIRECT', 'MATCH,DIRECT'], $config['rules']);
    }

    public function unavailableUsers(): array
    {
        return [
            [['banned' => 1]],
            [['expired_at' => 1]],
            [['u' => 600, 'd' => 400]],
        ];
    }

    public function testSupportsHysteria2TuicAnytlsAndModernSs2022()
    {
        $user = $this->user();
        $this->servers->shouldReceive('getAvailableServers')->once()->with($user)->andReturn([
            [
                'type' => 'v2node', 'protocol' => 'hysteria2', 'name' => 'jp-hy2',
                'host' => 'jp.example.com', 'port' => '30000-35000', 'mport' => '30000-35000',
                'obfs' => 'salamander', 'obfs_password' => 'secret',
                'server_name' => 'www.bing.com', 'up_mbps' => 100, 'down_mbps' => 50,
                'network_settings' => [
                    'hop_interval' => '15-30',
                    'quic_params' => [
                        'bbr_profile' => 'aggressive',
                        'init_stream_receive_window' => 8388608,
                        'max_stream_receive_window' => 16777216,
                        'init_conn_receive_window' => 20971520,
                        'max_conn_receive_window' => 41943040,
                    ],
                ],
            ],
            [
                'type' => 'v2node', 'protocol' => 'tuic', 'name' => 'tuic-node',
                'host' => 'tuic.example.com', 'port' => 443,
            ],
            [
                'type' => 'v2node', 'protocol' => 'anytls', 'name' => 'anytls-node',
                'host' => 'any.example.com', 'port' => 443,
            ],
            [
                'type' => 'shadowsocks', 'name' => 'ss2022-node', 'host' => 'ss.example.com',
                'port' => 8388, 'cipher' => '2022-blake3-aes-256-gcm', 'created_at' => 1700000000,
            ],
        ]);

        $config = $this->getConfig($user);
        $byName = array_column($config['proxies'], null, 'name');
        $this->assertSame(['jp-hy2', 'tuic-node', 'anytls-node', 'ss2022-node'], array_keys($byName));
        $this->assertSame('hysteria2', $byName['jp-hy2']['type']);
        $this->assertSame('30000-35000', $byName['jp-hy2']['ports']);
        $this->assertSame('15-30', $byName['jp-hy2']['hop-interval']);
        $this->assertSame('aggressive', $byName['jp-hy2']['bbr-profile']);
        $this->assertSame(8388608, $byName['jp-hy2']['initial-stream-receive-window']);
        $this->assertArrayNotHasKey('fast-open', $byName['jp-hy2']);
        $this->assertSame('tuic', $byName['tuic-node']['type']);
        $this->assertSame('anytls', $byName['anytls-node']['type']);
        $this->assertSame('ss', $byName['ss2022-node']['type']);
    }

    public function testSkipsBuiltinRejectDirectGroupsAndCascadesEmptyGroups()
    {
        file_put_contents($this->root . '/resources/rules/custom.app.clash.yaml', Yaml::dump([
            'proxies' => null,
            'proxy-groups' => [
                ['name' => '$app_name', 'type' => 'select', 'proxies' => ['🚀 节点选择', '🇭🇰 香港']],
                ['name' => '🚀 节点选择', 'type' => 'select', 'proxies' => ['🇭🇰 香港', '♻️ 自动选择']],
                ['name' => '♻️ 自动选择', 'type' => 'url-test', 'proxies' => [], 'url' => 'https://www.gstatic.com/generate_204', 'interval' => 300],
                ['name' => '🇭🇰 香港', 'type' => 'select', 'proxies' => ['/香港|HK/']],
                ['name' => 'EmptyParent', 'type' => 'select', 'proxies' => ['🇭🇰 香港', '/台湾|TW/']],
                ['name' => '📻 流媒体CN', 'type' => 'select', 'proxies' => ['DIRECT']],
                ['name' => '🇨🇳 国内', 'type' => 'select', 'proxies' => ['DIRECT', 'REJECT']],
                ['name' => '🛑 广告拦截', 'type' => 'select', 'proxies' => ['REJECT', 'DIRECT']],
            ],
            'rules' => ['RULE-SET,Local,EmptyParent', 'MATCH,🚀 节点选择'],
        ], 8));

        $user = $this->user();
        $this->servers->shouldReceive('getAvailableServers')->once()->with($user)
            ->andReturn([$this->server('v2node', ['protocol' => 'vless', 'name' => 'jp-node'])]);

        $config = $this->getConfig($user);
        $groupsByName = array_column($config['proxy-groups'], null, 'name');

        // Pure REJECT/DIRECT groups must NOT receive proxy nodes
        $this->assertSame(['REJECT', 'DIRECT'], $groupsByName['🛑 广告拦截']['proxies']);
        $this->assertSame(['DIRECT', 'REJECT'], $groupsByName['🇨🇳 国内']['proxies']);
        // Single-DIRECT media group keeps proxy node option
        $this->assertSame(['DIRECT', 'jp-node'], $groupsByName['📻 流媒体CN']['proxies']);
        // Unmatched regex group & its empty parent must be cascade-pruned without dangling refs
        $this->assertArrayNotHasKey('🇭🇰 香港', $groupsByName);
        $this->assertArrayNotHasKey('EmptyParent', $groupsByName);
        $this->assertNotContains('🇭🇰 香港', $groupsByName['🚀 节点选择']['proxies']);
        $this->assertNotContains('🇭🇰 香港', $groupsByName['Panel: "App"']['proxies']);
        $this->assertSame(['RULE-SET,Local,DIRECT', 'MATCH,🚀 节点选择'], $config['rules']);
    }

    public function testDefaultTemplateFallbackSupportsVless()
    {
        unlink($this->root . '/resources/rules/custom.app.clash.yaml');
        $this->writeTemplate('app.clash.yaml');
        $user = $this->user();
        $this->servers->shouldReceive('getAvailableServers')->once()->with($user)
            ->andReturn([$this->server('v2node', ['protocol' => 'vless'])]);
        $config = $this->getConfig($user);
        $this->assertSame('vless', $config['proxies'][0]['type']);
    }
}
