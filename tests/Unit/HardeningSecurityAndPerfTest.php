<?php

namespace Tests\Unit;

use App\Http\Controllers\V1\Admin\ConfigController;
use App\Http\Controllers\V1\Admin\UserController as AdminUserController;
use App\Http\Controllers\V1\Passport\AuthController;
use App\Http\Controllers\V1\Passport\CommController;
use App\Http\Controllers\V1\Server\UniProxyController;
use App\Http\Controllers\V1\Staff\UserController as StaffUserController;
use App\Http\Controllers\V1\User\TicketController;
use App\Http\Middleware\Admin as AdminMiddleware;
use App\Http\Middleware\Staff as StaffMiddleware;
use App\Http\Middleware\TrustProxies;
use App\Http\Middleware\User as UserMiddleware;
use App\Http\Requests\Admin\UserUpdate as AdminUserUpdate;
use App\Http\Requests\Passport\AuthLogin;
use App\Http\Requests\Passport\CommSendEmailVerify;
use App\Http\Requests\Staff\UserUpdate as StaffUserUpdate;
use App\Http\Routes\V1\AdminRoute;
use App\Http\Routes\V1\ClientRoute;
use App\Http\Routes\V1\PassportRoute;
use App\Http\Routes\V1\ServerRoute;
use App\Logging\MysqlLoggerHandler;
use App\Models\User;
use App\Services\AuthService;
use App\Services\ServerService;
use App\Utils\CacheKey;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\Repository as CacheRepository;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Routing\ResponseFactory;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Events\Dispatcher;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Facade;
use Illuminate\Translation\ArrayLoader;
use Illuminate\Translation\Translator;
use Laravel\Horizon\ProvisioningPlan;
use Mockery;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpKernel\Exception\HttpException;

class HardeningSecurityAndPerfTest extends TestCase
{
    private $app;
    private $cacheRepo;
    private $capsule;

    protected function setUp(): void
    {
        parent::setUp();
        $this->app = new Application(dirname(__DIR__, 2));
        $config = new ConfigRepository([
            'app' => [
                'key' => 'base64:' . base64_encode(random_bytes(32)),
                'url' => 'https://panel.example.com',
                'locale' => 'en',
                'fallback_locale' => 'en',
            ],
            'v2board' => [
                'app_name' => 'LotusBoard',
                'app_url' => 'https://panel.example.com',
                'password_limit_enable' => 1,
                'password_limit_count' => 3,
                'password_limit_expire' => 60,
                'stop_register' => 0,
                'email_verify' => 0,
                'device_limit_mode' => 0,
                'device_limit_users_cache_ttl' => 60,
                'server_node_cache_ttl' => 300,
                'server_user_cache_ttl' => 30,
                'max_sessions_per_user' => 3,
                'jwt_ttl' => 3600,
            ],
            'trustedproxy' => [
                'proxies' => TrustProxies::DEFAULT_PRIVATE_RANGES,
            ],
        ]);
        $this->app->instance('config', $config);

        $this->cacheRepo = new CacheRepository(new ArrayStore());
        $this->app->instance('cache', new class($this->cacheRepo) {
            private $repo;
            public function __construct($repo) { $this->repo = $repo; }
            public function store($name = null) { return $this->repo; }
            public function driver($name = null) { return $this->repo; }
            public function __call($method, $args) { return $this->repo->{$method}(...$args); }
        });
        $this->app->instance(RateLimiter::class, new RateLimiter($this->cacheRepo));
        $this->app->instance('translator', new Translator(new ArrayLoader(), 'en'));

        $responseFactory = Mockery::mock(ResponseFactory::class);
        $responseFactory->shouldReceive('make')->andReturnUsing(function ($body = '', $status = 200, $headers = []) {
            if (is_array($body)) {
                $body = json_encode($body);
                $headers = array_merge(['Content-Type' => 'application/json'], $headers);
            }
            return new Response($body, $status, $headers);
        });
        $responseFactory->shouldReceive('json')->andReturnUsing(function ($data = [], $status = 200, $headers = []) {
            return new Response(json_encode($data), $status, array_merge(['Content-Type' => 'application/json'], $headers));
        });
        $this->app->instance(ResponseFactory::class, $responseFactory);

        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($this->app);
        Application::setInstance($this->app);

        $this->setupSqliteUsersTable();
    }

    protected function tearDown(): void
    {
        try {
            Mockery::close();
        } finally {
            Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_ALL);
            Facade::clearResolvedInstances();
            Facade::setFacadeApplication(null);
            Application::setInstance(null);
            parent::tearDown();
        }
    }

    private function setupSqliteUsersTable(): void
    {
        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $this->capsule->schema()->create('v2_user', function ($table) {
            $table->increments('id');
            $table->string('email')->unique();
            $table->string('password');
            $table->string('password_algo')->nullable();
            $table->string('password_salt')->nullable();
            $table->string('uuid')->default('11111111-2222-4333-8444-555555555555');
            $table->string('token')->default('tok-1');
            $table->integer('is_admin')->default(0);
            $table->integer('is_staff')->default(0);
            $table->integer('banned')->default(0);
            $table->bigInteger('transfer_enable')->default(1073741824);
            $table->bigInteger('u')->default(0);
            $table->bigInteger('d')->default(0);
            $table->integer('plan_id')->nullable();
            $table->integer('group_id')->nullable();
            $table->integer('invite_user_id')->nullable();
            $table->integer('device_limit')->nullable();
            $table->integer('expired_at')->nullable();
            $table->integer('last_login_at')->nullable();
            $table->integer('created_at')->nullable();
            $table->integer('updated_at')->nullable();
        });

        $this->app->instance('db', $this->capsule->getDatabaseManager());
    }

    private function insertUser(array $attrs): User
    {
        $now = time();
        $defaults = [
            'email' => 'user@example.com',
            'password' => password_hash('ValidPass123!', PASSWORD_DEFAULT),
            'password_algo' => null,
            'password_salt' => null,
            'uuid' => '11111111-2222-4333-8444-' . str_pad((string)random_int(1, 999999999999), 12, '0', STR_PAD_LEFT),
            'token' => bin2hex(random_bytes(8)),
            'is_admin' => 0,
            'is_staff' => 0,
            'banned' => 0,
            'transfer_enable' => 1073741824,
            'u' => 0,
            'd' => 0,
            'created_at' => $now,
            'updated_at' => $now,
        ];
        $data = array_merge($defaults, $attrs);
        $id = $this->capsule->table('v2_user')->insertGetId($data);
        return User::find($id);
    }

    public function testConfigControllerWriteFallsBackOnReadOnlyDirectory(): void
    {
        $dir = sys_get_temp_dir() . '/lotus-ro-cfg-' . bin2hex(random_bytes(6));
        mkdir($dir, 0700, true);
        $file = $dir . '/v2board.php';
        file_put_contents($file, "<?php\n return ['app_name' => 'old'];");
        chmod($file, 0644);

        try {
            // Writable directory -> atomic tempnam + rename path succeeds
            $this->assertTrue(ConfigController::writeConfigFile($file, "<?php\n return ['app_name' => 'atomic'];"));
            $this->assertSame(['app_name' => 'atomic'], require $file);

            // Simulate blue-green `/www:ro` + writable single-file bind mount `/www/config/v2board.php`
            // Use a subclass overriding isDirectoryWritable so the fallback path is deterministically
            // verified even when PHPUnit runs as UID 0 (root) inside containers.
            $readOnlyCtrl = new class extends ConfigController {
                protected static function isDirectoryWritable(string $dir): bool
                {
                    return false;
                }
            };
            $this->assertTrue($readOnlyCtrl::writeConfigFile($file, "<?php\n return ['app_name' => 'inplace'];"));
            $this->assertSame(['app_name' => 'inplace'], require $file);

            // When running non-root, also verify real filesystem chmod 0500 read-only directory fallback
            if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
                chmod($dir, 0500);
                $this->assertFalse(is_writable($dir));
                $this->assertTrue(ConfigController::writeConfigFile($file, "<?php\n return ['app_name' => 'real-ro'];"));
                $this->assertSame(['app_name' => 'real-ro'], require $file);
                chmod($dir, 0700);
            }

            // Missing/unwritable target path returns false cleanly
            $this->assertFalse($readOnlyCtrl::writeConfigFile($dir . '/nonexistent/v2board.php', "<?php\n return [];"));
        } finally {
            @chmod($dir, 0700);
            @chmod($file, 0600);
            (new Filesystem())->deleteDirectory($dir);
        }
    }

    public function testAuthControllerNormalizesEmailCaseAndCountsNonExistentEmails(): void
    {
        $this->insertUser(['email' => 'alice@example.com']);
        $ctrl = new AuthController();

        $this->assertSame('alice@example.com', AuthController::normalizeEmail("  Alice@Example.COM \t"));

        // Mixed-case failed attempts MUST share the same normalized PASSWORD_ERROR_LIMIT key
        foreach (['Alice@example.com', 'ALICE@EXAMPLE.COM', 'alice@Example.Com'] as $idx => $variant) {
            $req = AuthLogin::create('/api/v1/passport/auth/login', 'POST', [
                'email' => $variant,
                'password' => 'WrongPass123!',
            ]);
            try {
                $ctrl->login($req);
                $this->fail('Expected login failure for wrong password');
            } catch (HttpException $e) {
                $this->assertSame(500, $e->getStatusCode());
                $this->assertSame('Incorrect email or password', $e->getMessage());
            }
            $this->assertSame($idx + 1, Cache::get(CacheKey::get('PASSWORD_ERROR_LIMIT', 'alice@example.com')));
        }

        // 4th attempt (even with valid password and different casing) must be locked out
        $lockedReq = AuthLogin::create('/api/v1/passport/auth/login', 'POST', [
            'email' => 'aLiCe@example.com',
            'password' => 'ValidPass123!',
        ]);
        try {
            $ctrl->login($lockedReq);
            $this->fail('Expected brute-force lockout');
        } catch (HttpException $e) {
            $this->assertSame(500, $e->getStatusCode());
            $this->assertStringContainsString('too many password errors', strtolower($e->getMessage()));
        }

        // Non-existent email MUST return identical error message AND increment PASSWORD_ERROR_LIMIT
        $ghostReq = AuthLogin::create('/api/v1/passport/auth/login', 'POST', [
            'email' => 'Ghost@Example.COM',
            'password' => 'WrongPass123!',
        ]);
        try {
            $ctrl->login($ghostReq);
            $this->fail('Expected non-existent email failure');
        } catch (HttpException $e) {
            $this->assertSame('Incorrect email or password', $e->getMessage());
        }
        $this->assertSame(1, Cache::get(CacheKey::get('PASSWORD_ERROR_LIMIT', 'ghost@example.com')));
    }

    public function testSendEmailVerifyRespectsStopRegisterPreventsEnumerationAndUsesRandomInt(): void
    {
        $this->insertUser(['email' => 'existing@example.com']);
        $ctrl = new CommController();

        // 1) stop_register=1 blocks registration verification requests (isforget=0 or omitted)
        $this->app['config']->set('v2board.stop_register', 1);
        $regReq = CommSendEmailVerify::create('/api/v1/passport/comm/sendEmailVerify', 'POST', [
            'email' => 'new@example.com',
            'isforget' => 0,
        ], [], [], ['REMOTE_ADDR' => '198.51.100.1']);
        try {
            $ctrl->sendEmailVerify($regReq);
            $this->fail('Expected Registration has closed when stop_register=1');
        } catch (HttpException $e) {
            $this->assertSame('Registration has closed', $e->getMessage());
        }

        // 2) stop_register=1 still allows isforget=1, and non-existent email returns generic success without code
        $forgetGhostReq = CommSendEmailVerify::create('/api/v1/passport/comm/sendEmailVerify', 'POST', [
            'email' => 'NoSuchUser@example.com',
            'isforget' => 1,
        ], [], [], ['REMOTE_ADDR' => '198.51.100.2']);
        $resp = $ctrl->sendEmailVerify($forgetGhostReq);
        $this->assertSame(200, $resp->getStatusCode());
        $this->assertNull(Cache::get(CacheKey::get('EMAIL_VERIFY_CODE', 'nosuchuser@example.com')));
        $this->assertNotNull(Cache::get(CacheKey::get('LAST_SEND_EMAIL_VERIFY_TIMESTAMP', 'nosuchuser@example.com')));

        // 3) stop_register=0 + isforget=0 on already-registered email returns generic success without leaking existence
        $this->app['config']->set('v2board.stop_register', 0);
        $dupReq = CommSendEmailVerify::create('/api/v1/passport/comm/sendEmailVerify', 'POST', [
            'email' => 'Existing@Example.com',
            'isforget' => 0,
        ], [], [], ['REMOTE_ADDR' => '198.51.100.3']);
        $dupResp = $ctrl->sendEmailVerify($dupReq);
        $this->assertSame(200, $dupResp->getStatusCode());
        $this->assertNull(Cache::get(CacheKey::get('EMAIL_VERIFY_CODE', 'existing@example.com')));

        // 4) Static guarantee: CommController uses CSPRNG random_int(), never rand()
        $source = file_get_contents(dirname(__DIR__, 2) . '/app/Http/Controllers/V1/Passport/CommController.php');
        $this->assertStringContainsString('random_int(100000, 999999)', $source);
        $this->assertSame(0, preg_match('/\brand\s*\(/', $source));
    }

    public function testRoutesAttachDistinctThrottlesAndStaticServerWhitelist(): void
    {
        $router = new Router(new Dispatcher($this->app), $this->app);
        $this->app['config']->set('v2board.secure_path', 'secret-panel');
        $router->group(['namespace' => 'App\\Http\\Controllers'], function ($r) {
            (new PassportRoute())->map($r);
            (new ClientRoute())->map($r);
            (new AdminRoute())->map($r);
            (new ServerRoute())->map($r);
        });
        $router->getRoutes()->refreshNameLookups();

        $findRoute = static function (string $method, string $uri) use ($router) {
            foreach ($router->getRoutes()->getRoutes() as $route) {
                if ($route->uri() === ltrim($uri, '/') && in_array($method, $route->methods(), true)) {
                    return $route;
                }
            }
            return null;
        };

        $loginRoute = $findRoute('POST', '/passport/auth/login');
        $this->assertNotNull($loginRoute);
        $this->assertContains('throttle:10,1,passport_login', $loginRoute->gatherMiddleware());

        $verifyRoute = $findRoute('POST', '/passport/comm/sendEmailVerify');
        $this->assertNotNull($verifyRoute);
        $this->assertContains('throttle:5,1,passport_email_verify', $verifyRoute->gatherMiddleware());

        $subRoute = $findRoute('GET', '/client/subscribe');
        $this->assertNotNull($subRoute);
        $subMw = $subRoute->gatherMiddleware();
        $this->assertContains('throttle:60,1,client_subscribe', $subMw);
        $this->assertLessThan(array_search('client', $subMw, true), array_search('throttle:60,1,client_subscribe', $subMw, true));

        $adminConfigRoute = $findRoute('POST', '/secret-panel/config/save');
        $this->assertNotNull($adminConfigRoute);
        $this->assertContains('throttle:120,1,admin_api', $adminConfigRoute->gatherMiddleware());

        // Static ServerRoute whitelist: allowed routes exist, wildcard dynamic reflection is gone
        $this->assertNotNull($findRoute('GET', '/server/UniProxy/user'));
        $this->assertNotNull($findRoute('GET', '/server/UniProxy/alivelist'));
        $this->assertNotNull($findRoute('POST', '/server/UniProxy/push'));
        $this->assertNull($findRoute('GET', '/server/{class}/{action}'));
        foreach ($router->getRoutes()->getRoutes() as $route) {
            $this->assertStringNotContainsString('{class}', $route->uri());
        }
    }

    public function testTrustProxiesHandlesCfConnectingIpSafely(): void
    {
        $mw = new TrustProxies($this->app['config']);

        // 1) Trusted proxy with CF-Connecting-IP only (no X-Forwarded-For) -> uses CF-Connecting-IP
        $req1 = Request::create('/api/v1/passport/auth/login', 'POST', [], [], [], [
            'REMOTE_ADDR' => '172.18.0.9',
            'HTTP_CF_CONNECTING_IP' => '203.0.113.10',
        ]);
        $ip1 = null;
        $mw->handle($req1, function (Request $r) use (&$ip1) {
            $ip1 = $r->ip();
            return new Response('ok');
        });
        $this->assertSame('203.0.113.10', $ip1);

        // 2) Direct untrusted client spoofing CF-Connecting-IP & X-Forwarded-For -> MUST return REMOTE_ADDR
        $req2 = Request::create('/api/v1/passport/auth/login', 'POST', [], [], [], [
            'REMOTE_ADDR' => '198.51.100.55',
            'HTTP_CF_CONNECTING_IP' => '203.0.113.99',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.99',
        ]);
        $ip2 = null;
        $mw->handle($req2, function (Request $r) use (&$ip2) {
            $ip2 = $r->ip();
            return new Response('ok');
        });
        $this->assertSame('198.51.100.55', $ip2);

        // 3) Trusted proxy where host Caddy already set a public X-Forwarded-For -> keeps verified XFF
        $req3 = Request::create('/api/v1/passport/auth/login', 'POST', [], [], [], [
            'REMOTE_ADDR' => '172.18.0.9',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.77',
            'HTTP_CF_CONNECTING_IP' => '203.0.113.99',
        ]);
        $ip3 = null;
        $mw->handle($req3, function (Request $r) use (&$ip3) {
            $ip3 = $r->ip();
            return new Response('ok');
        });
        $this->assertSame('198.51.100.77', $ip3);
    }

    public function testLoggingDefaultAndMysqlLoggerHandlerRedactsSecrets(): void
    {
        $prev = getenv('LOG_CHANNEL');
        putenv('LOG_CHANNEL');
        unset($_ENV['LOG_CHANNEL'], $_SERVER['LOG_CHANNEL']);
        try {
            $logCfg = require dirname(__DIR__, 2) . '/config/logging.php';
            $this->assertSame('stack', $logCfg['default']);
        } finally {
            if ($prev !== false) {
                putenv('LOG_CHANNEL=' . $prev);
                $_ENV['LOG_CHANNEL'] = $prev;
                $_SERVER['LOG_CHANNEL'] = $prev;
            }
        }

        $sanitized = MysqlLoggerHandler::sanitizeData([
            'email' => 'admin@example.com',
            'password' => 'SuperSecret123',
            'token' => 'sub-token-xyz',
            'auth_data' => 'jwt.header.sig',
            'server_token' => 'node-secret-key',
            'smtp_password' => 'mail-pass',
            'telegram_bot_token' => '123456:ABC',
            'secret' => 'my-secret',
            'key' => 'my-key',
            'tls_settings' => [
                'server_name' => 'www.apple.com',
                'private_key' => 'reality-priv-key',
                'ech_key' => 'ech-priv-key',
            ],
        ]);

        $this->assertSame('admin@example.com', $sanitized['email']);
        $this->assertSame('www.apple.com', $sanitized['tls_settings']['server_name']);
        foreach (['password', 'token', 'auth_data', 'server_token', 'smtp_password', 'telegram_bot_token', 'secret', 'key'] as $k) {
            $this->assertSame('[REDACTED]', $sanitized[$k], "Expected {$k} to be redacted");
        }
        $this->assertSame('[REDACTED]', $sanitized['tls_settings']['private_key']);
        $this->assertSame('[REDACTED]', $sanitized['tls_settings']['ech_key']);

        $maskedUri = MysqlLoggerHandler::sanitizeUri(
            '/api/v1/server/UniProxy/user?node_id=411&token=SECRET_NODE_TOKEN&auth_data=JWT123&key=K1&flag=meta'
        );
        $this->assertSame(
            '/api/v1/server/UniProxy/user?node_id=411&token=[REDACTED]&auth_data=[REDACTED]&key=[REDACTED]&flag=meta',
            $maskedUri
        );
    }

    public function testAuthMiddlewaresRejectQueryAuthDataAndAcceptHeader(): void
    {
        $admin = $this->insertUser(['email' => 'boss@example.com', 'is_admin' => 1, 'is_staff' => 1]);
        $authData = (new AuthService($admin))->generateAuthData(Request::create('/login', 'POST'))['auth_data'];

        foreach ([new AdminMiddleware(), new UserMiddleware(), new StaffMiddleware()] as $mw) {
            // Query string `?auth_data=` MUST be rejected with 403
            $queryReq = Request::create('/api/v1/test?auth_data=' . urlencode($authData), 'GET');
            try {
                $mw->handle($queryReq, function () { return new Response('ok'); });
                $this->fail(get_class($mw) . ' must reject query auth_data');
            } catch (HttpException $e) {
                $this->assertSame(403, $e->getStatusCode());
            }

            // Authorization header MUST succeed
            $headerReq = Request::create('/api/v1/test', 'GET', [], [], [], [
                'HTTP_AUTHORIZATION' => $authData,
            ]);
            $resp = $mw->handle($headerReq, function () { return new Response('ok', 200); });
            $this->assertSame(200, $resp->getStatusCode());
        }
    }

    public function testTicketControllerRejectsPrivateAndInjectedIps(): void
    {
        $this->assertSame('1.1.1.1', TicketController::resolvePublicClientIp('1.1.1.1'));
        $this->assertSame('2606:4700:4700::1111', TicketController::resolvePublicClientIp('2606:4700:4700::1111'));
        $this->assertNull(TicketController::resolvePublicClientIp('127.0.0.1'));
        $this->assertNull(TicketController::resolvePublicClientIp('10.0.0.1'));
        $this->assertNull(TicketController::resolvePublicClientIp('192.168.1.5'));
        $this->assertNull(TicketController::resolvePublicClientIp('169.254.169.254'));
        $this->assertNull(TicketController::resolvePublicClientIp('1.1.1.1/../../admin?foo=bar'));
        $this->assertNull(TicketController::resolvePublicClientIp('http://127.0.0.1:8080/internal'));

        // Private/invalid IP must return fallback immediately without performing external HTTP I/O
        $this->assertSame('无法确定用户地址', TicketController::lookupGeoLocation('127.0.0.1'));
        $this->assertSame('无法确定用户地址', TicketController::lookupGeoLocation('1.1.1.1/../ssrf'));
    }

    public function testStaffCannotModifyOrBanAdminOrStaffUsers(): void
    {
        $admin = $this->insertUser(['email' => 'admin@example.com', 'is_admin' => 1]);
        $staff = $this->insertUser(['email' => 'staff@example.com', 'is_staff' => 1]);
        $normal = $this->insertUser(['email' => 'normal@example.com']);
        $ctrl = new StaffUserController();

        $makeStaffUpdate = static function (array $payload): StaffUserUpdate {
            $req = StaffUserUpdate::create('/api/v1/staff/user/update', 'POST', $payload);
            $validator = Mockery::mock(\Illuminate\Contracts\Validation\Validator::class);
            $validator->shouldReceive('validated')->andReturn($payload);
            $req->setValidator($validator);
            return $req;
        };

        // Staff attempting to modify Admin MUST be blocked (403) and admin record unchanged
        foreach ([$admin, $staff] as $privileged) {
            $req = $makeStaffUpdate([
                'id' => $privileged->id,
                'email' => 'hijacked@example.com',
                'password' => 'NewHijackPass123!',
                'banned' => 0,
            ]);
            try {
                $ctrl->update($req);
                $this->fail('Staff must not update privileged user #' . $privileged->id);
            } catch (HttpException $e) {
                $this->assertSame(403, $e->getStatusCode());
            }
            $reloaded = User::find($privileged->id);
            $this->assertSame($privileged->email, $reloaded->email);
            $this->assertSame($privileged->password, $reloaded->password);
        }

        // Staff updating normal user succeeds and revokes sessions when password changes
        $normalToken = (new AuthService($normal))->generateAuthData(Request::create('/login', 'POST'))['auth_data'];
        $this->assertIsArray(AuthService::decryptAuthData($normalToken));

        $okReq = $makeStaffUpdate([
            'id' => $normal->id,
            'email' => 'normal-updated@example.com',
            'password' => 'ResetPass123!',
            'banned' => 0,
        ]);
        $resp = $ctrl->update($okReq);
        $this->assertSame(200, $resp->getStatusCode());
        $this->assertSame('normal-updated@example.com', User::find($normal->id)->email);
        $this->assertFalse(AuthService::decryptAuthData($normalToken));

        // Staff ban() uses working filter() and NEVER bans admin/staff
        $banReq = Request::create('/api/v1/staff/user/ban', 'POST', [
            'filter' => [
                ['key' => 'email', 'condition' => '模糊', 'value' => '@example.com'],
            ],
        ]);
        $banResp = $ctrl->ban($banReq);
        $this->assertSame(200, $banResp->getStatusCode());
        $this->assertSame(0, (int)User::find($admin->id)->banned);
        $this->assertSame(0, (int)User::find($staff->id)->banned);
        $this->assertSame(1, (int)User::find($normal->id)->banned);
    }

    public function testAdminUpdateRevokesSessionsOnPasswordChangeOrPrivilegeDowngradeAndAuthServiceCapsSessions(): void
    {
        $admin = $this->insertUser(['email' => 'demote@example.com', 'is_admin' => 1, 'is_staff' => 0]);
        $authService = new AuthService($admin);

        // Session cap (configured to 3 in setUp): creating 4 sessions evicts the oldest and forgets its cached JWT
        $tokens = [];
        for ($i = 0; $i < 4; $i++) {
            $tokens[] = $authService->generateAuthData(Request::create('/login', 'POST'))['auth_data'];
        }
        $this->assertCount(3, $authService->getSessions());
        $this->assertFalse(AuthService::decryptAuthData($tokens[0]));
        $this->assertIsArray(AuthService::decryptAuthData($tokens[3]));

        // Downgrading is_admin 1 -> 0 via Admin\UserController::update() MUST immediately revoke all sessions + JWT cache
        $ctrl = new AdminUserController();
        $payload = [
            'id' => $admin->id,
            'email' => 'demote@example.com',
            'banned' => 0,
            'is_admin' => 0,
            'is_staff' => 0,
        ];
        $req = AdminUserUpdate::create('/api/v1/admin/user/update', 'POST', $payload);
        $validator = Mockery::mock(\Illuminate\Contracts\Validation\Validator::class);
        $validator->shouldReceive('validated')->andReturn($payload);
        $req->setValidator($validator);

        $resp = $ctrl->update($req);
        $this->assertSame(200, $resp->getStatusCode());
        $this->assertSame(0, (int)User::find($admin->id)->is_admin);
        $this->assertFalse(AuthService::decryptAuthData($tokens[3]));
        $this->assertSame([], $authService->getSessions());

        // Password change also revokes all sessions
        $tokenAfter = $authService->generateAuthData(Request::create('/login', 'POST'))['auth_data'];
        $this->assertIsArray(AuthService::decryptAuthData($tokenAfter));
        $pwdPayload = [
            'id' => $admin->id,
            'email' => 'demote@example.com',
            'password' => 'BrandNewPass123!',
            'banned' => 0,
            'is_admin' => 0,
            'is_staff' => 0,
        ];
        $pwdReq = AdminUserUpdate::create('/api/v1/admin/user/update', 'POST', $pwdPayload);
        $pwdVal = Mockery::mock(\Illuminate\Contracts\Validation\Validator::class);
        $pwdVal->shouldReceive('validated')->andReturn($pwdPayload);
        $pwdReq->setValidator($pwdVal);
        $ctrl->update($pwdReq);
        $this->assertFalse(AuthService::decryptAuthData($tokenAfter));
    }

    public function testUniProxyAlivelistAndUserReturnEtagOn200And304(): void
    {
        $ref = new \ReflectionClass(UniProxyController::class);
        /** @var UniProxyController $ctrl */
        $ctrl = $ref->newInstanceWithoutConstructor();

        // 1) alivelist: 0 device-limited users -> 200 with ETag, caches DEVICE_LIMITED_USER_IDS_V1, then 304 WITH ETag
        $firstResp = $ctrl->alivelist(Request::create('/api/v1/server/UniProxy/alivelist', 'GET'));
        $this->assertSame(200, $firstResp->getStatusCode());
        $this->assertSame('{"alive":{}}', $firstResp->getContent());
        $etag = $firstResp->headers->get('ETag');
        $this->assertNotEmpty($etag);
        $this->assertSame([], Cache::get('DEVICE_LIMITED_USER_IDS_V1'));

        $secondResp = $ctrl->alivelist(Request::create(
            '/api/v1/server/UniProxy/alivelist',
            'GET',
            [],
            [],
            [],
            ['HTTP_IF_NONE_MATCH' => $etag]
        ));
        $this->assertSame(304, $secondResp->getStatusCode());
        $this->assertSame('', $secondResp->getContent());
        $this->assertSame($etag, $secondResp->headers->get('ETag'));

        // 2) UniProxy/user: 304 MUST include ETag header (RFC 9110 §15.4.5)
        $nodeTypeProp = $ref->getProperty('nodeType');
        $nodeInfoProp = $ref->getProperty('nodeInfo');
        $serverSvcProp = $ref->getProperty('serverService');
        $nodeTypeProp->setValue($ctrl, 'v2node');
        $nodeInfoProp->setValue($ctrl, (object)['id' => 411, 'group_id' => [1]]);

        $mockSvc = Mockery::mock(ServerService::class);
        $mockSvc->shouldReceive('getAvailableUsersForNode')->once()->with([1])->andReturn([
            ['id' => 1, 'uuid' => '11111111-2222-4333-8444-555555555555'],
        ]);
        $serverSvcProp->setValue($ctrl, $mockSvc);

        $userResp1 = $ctrl->user(Request::create('/api/v1/server/UniProxy/user', 'GET'));
        $this->assertSame(200, $userResp1->getStatusCode());
        $userEtag = $userResp1->headers->get('ETag');
        $this->assertNotEmpty($userEtag);

        $userResp2 = $ctrl->user(Request::create(
            '/api/v1/server/UniProxy/user',
            'GET',
            [],
            [],
            [],
            ['HTTP_IF_NONE_MATCH' => $userEtag]
        ));
        $this->assertSame(304, $userResp2->getStatusCode());
        $this->assertSame('', $userResp2->getContent());
        $this->assertSame($userEtag, $userResp2->headers->get('ETag'));
    }

    public function testHorizonProvisioningPlanHasNoPhantomSupervisorOne(): void
    {
        $horizonCfg = require dirname(__DIR__, 2) . '/config/horizon.php';
        $plan = new ProvisioningPlan('test-master', $horizonCfg['environments'], $horizonCfg['defaults']);
        $prodSupervisors = $plan->parsed['production']->keys()->all();
        $this->assertSame(['V2board'], $prodSupervisors);
        $this->assertSame('simple', $plan->optionsFor('production', 'V2board')->balance);

        // Verify HorizonServiceProvider enforces admin-only authorization (safe for APP_ENV=production)
        $provider = new \App\Providers\HorizonServiceProvider($this->app);
        $authMethod = new \ReflectionMethod($provider, 'authorization');
        $authMethod->invoke($provider);

        $guestReq = Request::create('/monitor/api/stats', 'GET');
        $this->assertFalse(\Laravel\Horizon\Horizon::check($guestReq));

        $nonAdminReq = Request::create('/monitor/api/stats', 'GET');
        $nonAdminReq->merge(['user' => ['id' => 2, 'is_admin' => 0]]);
        $this->assertFalse(\Laravel\Horizon\Horizon::check($nonAdminReq));

        $adminReq = Request::create('/monitor/api/stats', 'GET');
        $adminReq->merge(['user' => ['id' => 1, 'is_admin' => 1]]);
        $this->assertTrue(\Laravel\Horizon\Horizon::check($adminReq));
    }
}
