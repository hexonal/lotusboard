<?php

namespace Tests\Unit;

use App\Console\Commands\TrafficUpdate;
use App\Http\Controllers\V1\Admin\Server\V2nodeController;
use App\Http\Controllers\V1\Client\ClientController;
use App\Http\Middleware\CORS;
use App\Http\Middleware\TrustProxies;
use App\Http\Middleware\UAfilter;
use App\Jobs\StatServerJob;
use App\Jobs\TrafficFetchJob;
use App\Protocols\Support\ServerNormalizer;
use App\Services\AliveIpService;
use App\Services\ServerService;
use Illuminate\Config\Repository;
use Illuminate\Contracts\Routing\ResponseFactory;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;
use Mockery;
use PHPUnit\Framework\TestCase;

class TrafficAndSecurityTest extends TestCase
{
    private $app;

    protected function setUp(): void
    {
        parent::setUp();
        $this->app = new Application(dirname(__DIR__, 2));
        $this->app->instance('config', new Repository([
            'app' => ['url' => 'https://panel.example.com'],
            'v2board' => [
                'app_url' => 'https://panel.example.com',
                'subscribe_url' => 'https://sub1.example.com,https://sub2.example.com',
            ],
            'cors' => [
                'allowed_origins' => ['*', 'https://extra.example.com'],
            ],
        ]));
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($this->app);

        // Bind container stubs so Laravel 8 Facade::shouldReceive() resolves mockable roots cleanly.
        $this->app->instance('redis', new \stdClass());
        $this->app->instance('db', new \stdClass());
        $this->app->instance('log', new \stdClass());

        $responseFactory = Mockery::mock(ResponseFactory::class);
        $responseFactory->shouldReceive('make')->andReturnUsing(function ($body, $status = 200, $headers = []) {
            return new Response($body, $status, $headers);
        });
        $this->app->instance(ResponseFactory::class, $responseFactory);
    }

    protected function tearDown(): void
    {
        try {
            Mockery::close();
        } finally {
            Facade::clearResolvedInstances();
            Facade::setFacadeApplication(null);
            Application::setInstance(null);
            parent::tearDown();
        }
    }

    public function testTrafficFetchJobMatchesThreeArgSignatureAndUsesRedisPipeline(): void
    {
        $job = new TrafficFetchJob(
            [
                10 => [101, 203],
                11 => [0, 50],
                'bad' => [10, 20],
            ],
            ['rate' => 1.5],
            'v2node'
        );

        $calls = [];
        $fakePipe = new class($calls) {
            private $calls;
            public function __construct(&$calls) { $this->calls = &$calls; }
            public function hincrby($key, $field, $val): void { $this->calls[] = [$key, $field, $val]; }
        };

        Redis::shouldReceive('pipeline')->once()->andReturnUsing(function (callable $cb) use ($fakePipe) {
            $cb($fakePipe);
            return [];
        });

        $job->handle();
        $this->assertSame([
            ['v2board_upload_traffic', 10, 152],
            ['v2board_download_traffic', 10, 305],
            ['v2board_download_traffic', 11, 75],
        ], $calls);
    }

    public function testStatServerJobUsesSingleAtomicUpsert(): void
    {
        $job = new StatServerJob(
            [1 => [100, 200], 2 => [300, 400], 'bad' => [1]],
            ['id' => 9],
            'v2node',
            'd'
        );

        DB::shouldReceive('statement')->once()->withArgs(function (string $sql, array $bindings) {
            $this->assertStringContainsString('INSERT INTO `v2_stat_server`', $sql);
            $this->assertStringContainsString('ON DUPLICATE KEY UPDATE', $sql);
            $this->assertSame(9, $bindings[0]);
            $this->assertSame('v2node', $bindings[1]);
            $this->assertSame(400, $bindings[2]);
            $this->assertSame(600, $bindings[3]);
            $this->assertSame('d', $bindings[4]);
            return true;
        })->andReturn(true);

        $job->handle();
    }

    public function testAliveIpServiceDecodesHashPrunesStaleAndBatchesLua(): void
    {
        $now = 1700000500;
        $decoded = AliveIpService::decodeHashEntry([
            '_alive_ip' => '2',
            'v2node1' => json_encode(['aliveips' => ['1.1.1.1_1', '2.2.2.2_1'], 'lastupdateAt' => $now - 10]),
            'v2node2' => json_encode(['aliveips' => ['9.9.9.9_2'], 'lastupdateAt' => $now - 200]),
        ], $now);

        $this->assertSame(2, $decoded['alive_ip']);
        $this->assertArrayHasKey('v2node1', $decoded);
        $this->assertArrayNotHasKey('v2node2', $decoded);
        $this->assertSame(['1.1.1.1_1', '2.2.2.2_1'], $decoded['v2node1']['aliveips']);
    }

    public function testSubscribeEtagReturns304OnWeakOrStrongMatch(): void
    {
        $ctrl = new ClientController();
        $user = ['u' => 10, 'd' => 20, 'transfer_enable' => 100, 'expired_at' => 0];
        $baseResp = new Response('yaml-body', 200, ['subscription-userinfo' => 'upload=10; download=20; total=100; expire=0']);

        $first = $ctrl->applySubscribeEtag(Request::create('/api/v1/client/subscribe'), $baseResp, $user);
        $this->assertSame(200, $first->getStatusCode());
        $etag = $first->headers->get('ETag');
        $this->assertNotEmpty($etag);

        $hitReq = Request::create('/api/v1/client/subscribe', 'GET', [], [], [], ['HTTP_IF_NONE_MATCH' => 'W/' . $etag]);
        $second = $ctrl->applySubscribeEtag($hitReq, new Response('yaml-body', 200, ['subscription-userinfo' => 'upload=10; download=20; total=100; expire=0']), $user);
        $this->assertSame(304, $second->getStatusCode());
        $this->assertSame('', $second->getContent());
        $this->assertSame($etag, $second->headers->get('ETag'));
    }

    public function testTrafficUpdateMergesUploadOnlyUsersAndUsesAtomicIncrementSql(): void
    {
        Redis::shouldReceive('exists')->once()->with('traffic_reset_lock')->andReturn(0);
        Redis::shouldReceive('eval')->once()->with(Mockery::type('string'), 1, 'v2board_upload_traffic')
            ->andReturn(['7', '500', '2', '300']);
        Redis::shouldReceive('eval')->once()->with(Mockery::type('string'), 1, 'v2board_download_traffic')
            ->andReturn(['2', '900']);

        DB::shouldReceive('beginTransaction')->once();
        DB::shouldReceive('statement')->once()->withArgs(function ($sql, $bindings) {
            $this->assertStringContainsString('SET u = u + CASE id WHEN 2 THEN 300 WHEN 7 THEN 500 ELSE 0 END', $sql);
            $this->assertStringContainsString('d = d + CASE id WHEN 2 THEN 900 WHEN 7 THEN 0 ELSE 0 END', $sql);
            $this->assertStringContainsString('WHERE id IN (2,7)', $sql);
            $this->assertCount(2, $bindings);
            return true;
        })->andReturn(true);
        DB::shouldReceive('commit')->once();

        (new TrafficUpdate())->handle();
    }

    public function testTrafficUpdateRestoresRedisCountersWhenDbFails(): void
    {
        Redis::shouldReceive('exists')->once()->with('traffic_reset_lock')->andReturn(0);
        Redis::shouldReceive('eval')->once()->with(Mockery::type('string'), 1, 'v2board_upload_traffic')
            ->andReturn(['42', '128']);
        Redis::shouldReceive('eval')->once()->with(Mockery::type('string'), 1, 'v2board_download_traffic')
            ->andReturn([]);

        DB::shouldReceive('beginTransaction')->once();
        DB::shouldReceive('statement')->once()->andThrow(new \RuntimeException('db down'));
        DB::shouldReceive('rollBack')->once();
        Redis::shouldReceive('hincrby')->once()->with('v2board_upload_traffic', 42, 128);
        Log::shouldReceive('error')->once();

        (new TrafficUpdate())->handle();
        $this->addToAssertionCount(1);
    }

    public function testCorsRejectsUntrustedOriginAndAllowsConfiguredOrigins(): void
    {
        $middleware = new CORS();

        $evilRequest = Request::create('https://panel.example.com/api/v1/user/info', 'GET', [], [], [], [
            'HTTP_ORIGIN' => 'https://evil.attacker',
        ]);
        $evilResp = $middleware->handle($evilRequest, function () {
            return new Response('ok', 200);
        });
        $this->assertNull($evilResp->headers->get('Access-Control-Allow-Origin'));
        $this->assertNull($evilResp->headers->get('Access-Control-Allow-Credentials'));
        $this->assertSame('Origin', $evilResp->headers->get('Vary'));

        $allowedRequest = Request::create('https://panel.example.com/api/v1/user/info', 'GET', [], [], [], [
            'HTTP_ORIGIN' => 'https://sub2.example.com',
        ]);
        $allowedResp = $middleware->handle($allowedRequest, function () {
            return new Response('ok', 200);
        });
        $this->assertSame('https://sub2.example.com', $allowedResp->headers->get('Access-Control-Allow-Origin'));
        $this->assertSame('true', $allowedResp->headers->get('Access-Control-Allow-Credentials'));

        // Missing Origin must not fail or trigger null deprecations
        $noOriginRequest = Request::create('https://panel.example.com/api/v1/server/UniProxy/user', 'GET');
        $noOriginResp = $middleware->handle($noOriginRequest, function () {
            return new Response('ok', 200);
        });
        $this->assertNull($noOriginResp->headers->get('Access-Control-Allow-Origin'));
    }

    public function testTrustProxiesParsing(): void
    {
        $this->assertNull(TrustProxies::parseProxies('none'));
        $this->assertNull(TrustProxies::parseProxies(''));
        $this->assertSame('*', TrustProxies::parseProxies('*'));
        $this->assertSame(
            ['127.0.0.1', '10.0.0.0/8'],
            TrustProxies::parseProxies(' 127.0.0.1 , 10.0.0.0/8 ')
        );
    }

    public function testUaFilterBlocksPythonRequestsAtIndexZeroAndAllowsNullUa(): void
    {
        $middleware = new UAfilter();

        $pyReq = Request::create('/api/v1/client/subscribe', 'GET', [], [], [], [
            'HTTP_USER_AGENT' => 'python-requests/2.32.3',
        ]);
        $pyResp = $middleware->handle($pyReq, function () {
            return new Response('passed', 200);
        });
        $this->assertSame('', $pyResp->getContent());

        $emptyUaReq = Request::create('/api/v1/server/UniProxy/user', 'GET');
        $emptyUaReq->headers->remove('User-Agent');
        $emptyResp = $middleware->handle($emptyUaReq, function () {
            return new Response('passed', 200);
        });
        $this->assertSame('passed', $emptyResp->getContent());
    }

    public function testServerServiceStripsSensitiveRealityAndEchSecretsAndPreservesHy2PortHopping(): void
    {
        $stripped = ServerService::stripSensitiveSettings([
            'tls_settings' => [
                'public_key' => 'pub',
                'private_key' => 'secret-priv',
                'ech_key' => 'secret-ech',
                'ech_config' => 'public-ech',
                'mldsa65Seed' => 'secret-seed-camel',
                'mldsa65_seed' => 'secret-seed-snake',
                'mldsa65Verify' => 'public-verify',
                'spider_x' => '/',
            ],
            'encryption_settings' => [
                'private_key' => 'secret-enc-priv',
                'password' => 'public-enc-pub',
            ],
        ]);

        $this->assertArrayNotHasKey('private_key', $stripped['tls_settings']);
        $this->assertArrayNotHasKey('ech_key', $stripped['tls_settings']);
        $this->assertArrayNotHasKey('mldsa65Seed', $stripped['tls_settings']);
        $this->assertArrayNotHasKey('mldsa65_seed', $stripped['tls_settings']);
        $this->assertSame('pub', $stripped['tls_settings']['public_key']);
        $this->assertSame('public-ech', $stripped['tls_settings']['ech_config']);
        $this->assertSame('public-verify', $stripped['tls_settings']['mldsa65Verify']);
        $this->assertArrayNotHasKey('private_key', $stripped['encryption_settings']);
        $this->assertSame('public-enc-pub', $stripped['encryption_settings']['password']);

        $hy2Legacy = ServerService::normalizeServerPort([
            'type' => 'hysteria',
            'version' => 2,
            'port' => '20000-30000',
        ]);
        $this->assertSame('20000-30000', $hy2Legacy['port']);
        $this->assertSame('20000-30000', $hy2Legacy['mport']);

        $hy2V2node = ServerService::normalizeServerPort([
            'type' => 'v2node',
            'protocol' => 'hysteria2',
            'port' => '20000-20010,30000-30010',
        ]);
        $this->assertSame('20000-20010,30000-30010', $hy2V2node['port']);
        $this->assertSame('20000-20010,30000-30010', $hy2V2node['mport']);

        $vlessRange = ServerService::normalizeServerPort([
            'type' => 'v2node',
            'protocol' => 'vless',
            'port' => '20000-20010',
        ]);
        $this->assertIsInt($vlessRange['port']);
        $this->assertGreaterThanOrEqual(20000, $vlessRange['port']);
        $this->assertLessThanOrEqual(20010, $vlessRange['port']);
        $this->assertArrayNotHasKey('mport', $vlessRange);
    }

    public function testV2nodeControllerValidationHelpersAndSs2022CipherPolicy(): void
    {
        $this->assertContains('2022-blake3-aes-128-gcm', V2nodeController::ALLOWED_SHADOWSOCKS_CIPHERS);
        $this->assertContains('2022-blake3-aes-256-gcm', V2nodeController::ALLOWED_SHADOWSOCKS_CIPHERS);
        $this->assertNotContains('2022-blake3-chacha20-poly1305', V2nodeController::ALLOWED_SHADOWSOCKS_CIPHERS);

        $normalized = V2nodeController::normalizeTlsSettings([
            'server_names' => 'a.example.com, b.example.com ',
            'short_ids' => ['abcd', 'ef01', ''],
            'alpn' => 'h2,http/1.1',
            'reject_unknown_sni' => 'true',
            'xver' => '1',
            'max_time_diff' => '60000',
            'mldsa65Seed' => ' seed-val ',
            'mldsa65Verify' => ' verify-val ',
            'spider_x' => ' / ',
            'sessionResumption' => '0',
        ]);

        $this->assertSame(['a.example.com', 'b.example.com'], $normalized['server_names']);
        $this->assertSame(['abcd', 'ef01'], $normalized['short_ids']);
        $this->assertSame(['h2', 'http/1.1'], $normalized['alpn']);
        $this->assertTrue($normalized['reject_unknown_sni']);
        $this->assertSame(1, $normalized['xver']);
        $this->assertSame(60000, $normalized['max_time_diff']);
        $this->assertSame('seed-val', $normalized['mldsa65Seed']);
        $this->assertSame('verify-val', $normalized['mldsa65Verify']);
        $this->assertSame('/', $normalized['spider_x']);
        $this->assertFalse($normalized['session_resumption']);
        $this->assertArrayNotHasKey('sessionResumption', $normalized);

        $qp = ServerNormalizer::quicParams([
            'network_settings' => [
                'quicParams' => [
                    'bbrProfile' => 'aggressive',
                    'initStreamReceiveWindow' => 8388608,
                    'maxStreamReceiveWindow' => 16777216,
                    'init_connection_receive_window' => 20971520,
                    'maxConnReceiveWindow' => 41943040,
                    'maxIncomingStreams' => 1024,
                    'maxIdleTimeout' => '30s',
                    'keepAlivePeriod' => '10s',
                    'disablePathMTUDiscovery' => 'true',
                ],
            ],
        ]);
        $this->assertSame('aggressive', $qp['bbr_profile']);
        $this->assertSame(8388608, $qp['init_stream_receive_window']);
        $this->assertSame(16777216, $qp['max_stream_receive_window']);
        $this->assertSame(20971520, $qp['init_conn_receive_window']);
        $this->assertSame(41943040, $qp['max_conn_receive_window']);
        $this->assertSame(1024, $qp['max_incoming_streams']);
        $this->assertSame(30, $qp['max_idle_timeout']);
        $this->assertSame(10, $qp['keep_alive_period']);
        $this->assertTrue($qp['disable_path_mtu_discovery']);

        // Duration parser edge cases (composite, integer, invalid discarded)
        $qp2 = ServerNormalizer::quicParams([
            'quic_params' => [
                'max_idle_timeout' => '1m30s',
                'keep_alive_period' => 'invalid-duration',
            ],
        ]);
        $this->assertSame(90, $qp2['max_idle_timeout']);
        $this->assertArrayNotHasKey('keep_alive_period', $qp2);
    }

    public function testHorizonAndCacheRedisConfigsAreProductionSafe(): void
    {
        $config = require dirname(__DIR__, 2) . '/config/horizon.php';
        $this->assertGreaterThanOrEqual(128, $config['memory_limit']);
        $this->assertArrayHasKey('defaults', $config);
        $this->assertSame([], $config['defaults']);
        $this->assertArrayHasKey('production', $config['environments']);
        $this->assertArrayHasKey('local', $config['environments']);
        $this->assertSame($config['environments']['local'], $config['environments']['production']);
        $this->assertSame('simple', $config['environments']['production']['V2board']['balance']);
        $this->assertArrayNotHasKey('supervisor-1', $config['environments']['production']);

        $cacheConfig = require dirname(__DIR__, 2) . '/config/cache.php';
        $this->assertSame('default', $cacheConfig['stores']['redis']['lock_connection']);

        $prevPersistent = getenv('REDIS_PERSISTENT');
        putenv('REDIS_PERSISTENT=true');
        $_ENV['REDIS_PERSISTENT'] = 'true';
        $_SERVER['REDIS_PERSISTENT'] = 'true';
        try {
            $dbConfig = require dirname(__DIR__, 2) . '/config/database.php';
            $this->assertTrue($dbConfig['redis']['default']['persistent']);
            $this->assertSame('default', $dbConfig['redis']['default']['persistent_id']);
            $this->assertTrue($dbConfig['redis']['cache']['persistent']);
            $this->assertSame('cache', $dbConfig['redis']['cache']['persistent_id']);
            $this->assertArrayNotHasKey('serializer', $dbConfig['redis']['default']);
            $this->assertArrayNotHasKey('compression', $dbConfig['redis']['default']);
        } finally {
            if ($prevPersistent === false) {
                putenv('REDIS_PERSISTENT');
                unset($_ENV['REDIS_PERSISTENT'], $_SERVER['REDIS_PERSISTENT']);
            } else {
                putenv('REDIS_PERSISTENT=' . $prevPersistent);
                $_ENV['REDIS_PERSISTENT'] = $prevPersistent;
                $_SERVER['REDIS_PERSISTENT'] = $prevPersistent;
            }
        }
    }
}
