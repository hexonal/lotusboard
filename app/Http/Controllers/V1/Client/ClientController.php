<?php

namespace App\Http\Controllers\V1\Client;

use App\Http\Controllers\Controller;
use App\Http\Controllers\V1\Server\Concerns\EtagHelpers;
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
use App\Protocols\Surfboard;
use App\Protocols\Surge;
use App\Protocols\V2rayN;
use App\Protocols\V2rayNG;
use App\Protocols\v2RayTun;
use App\Services\ServerService;
use App\Services\UserService;
use App\Utils\Helper;
use Illuminate\Http\Request;

class ClientController extends Controller
{
    use EtagHelpers;

    /**
     * Explicit priority-ordered client flag routing table.
     * Mihomo/Meta variants MUST precede legacy Clash so modern clients never fall back to Clash.php.
     */
    private const CLIENT_ROUTES = [
        // Mihomo / Clash Meta family
        ['verge', ClashVerge::class],
        ['nyanpasu', ClashNyanpasu::class],
        ['mihomo', ClashMeta::class],
        ['meta', ClashMeta::class],
        ['flclash', ClashMeta::class],
        ['clashmi', ClashMeta::class],
        ['clash.party', ClashMeta::class],
        ['mihomo.party', ClashMeta::class],
        ['clash-party', ClashMeta::class],
        ['clashbox', ClashMeta::class],
        ['koala', ClashMeta::class],
        ['sparkle', ClashMeta::class],
        ['gui.for.clash', ClashMeta::class],
        ['clashx.meta', ClashMeta::class],
        ['clashmetaforandroid', ClashMeta::class],
        // Apple / cross-platform rule clients
        ['stash', Stash::class],
        ['shadowrocket', Shadowrocket::class],
        ['surge', Surge::class],
        ['loon', Loon::class],
        ['quantumult%20x', QuantumultX::class],
        ['quantumult x', QuantumultX::class],
        ['quantumultx', QuantumultX::class],
        ['surfboard', Surfboard::class],
        // Xray / URI clients
        ['v2raytun', v2RayTun::class],
        ['v2rayng', V2rayNG::class],
        ['v2rayn', V2rayN::class],
        ['happ', v2RayTun::class],
        ['hiddify', v2RayTun::class],
        ['karing', v2RayTun::class],
        ['passwall', Passwall::class],
        ['ssrplus', SSRPlus::class],
        ['sagernet', SagerNet::class],
        ['nekobox', SagerNet::class],
        ['nekoray', SagerNet::class],
        ['shadowsocks', Shadowsocks::class],
        // Legacy Clash (only when no Mihomo/Meta client matched above)
        ['clash', Clash::class],
        ['general', General::class],
    ];

    public function subscribe(Request $request)
    {
        $flag = $request->input('flag');
        if (!is_string($flag) || trim($flag) === '') {
            $flag = (string)($request->header('User-Agent') ?? ($_SERVER['HTTP_USER_AGENT'] ?? ''));
        }
        $flag = strtolower(trim($flag));
        $user = $request->user;
        $userService = new UserService();
        if ($userService->isAvailable($user) && $userService->hasUnusedTraffic($user)) {
            $serverService = app(ServerService::class);
            $servers = $serverService->getAvailableServers($user);

            $handler = $this->resolveHandler($flag, $user, $servers);
            $response = $handler->handle();
            return $this->applySubscribeEtag($request, $response, $user);
        }
    }

    public function applySubscribeEtag(Request $request, $response, $user)
    {
        $body = is_object($response) && method_exists($response, 'getContent')
            ? (string)$response->getContent()
            : (string)$response;
        $userInfo = '';
        if (is_object($response) && isset($response->headers) && method_exists($response->headers, 'get')) {
            $userInfo = (string)($response->headers->get('subscription-userinfo') ?? '');
        }
        if ($userInfo === '' && (is_array($user) || $user instanceof \ArrayAccess)) {
            $u = $user['u'] ?? 0;
            $d = $user['d'] ?? 0;
            $t = $user['transfer_enable'] ?? 0;
            $e = $user['expired_at'] ?? 0;
            $userInfo = "upload={$u}; download={$d}; total={$t}; expire={$e}";
        }
        $eTag = sha1($body . '|' . $userInfo);

        if ($this->ifNoneMatchHit($request, $eTag)) {
            $headers = ['ETag' => "\"{$eTag}\""];
            if ($userInfo !== '') {
                $headers['subscription-userinfo'] = $userInfo;
            }
            return response('', 304, $headers);
        }

        if (is_object($response) && method_exists($response, 'header')) {
            return $response->header('ETag', "\"{$eTag}\"");
        }
        return response($body, 200, ['ETag' => "\"{$eTag}\""]);
    }

    public function resolveHandler(string $flag, $user, array $servers)
    {
        $flag = strtolower(trim($flag));

        if ($flag !== '' && self::isSingboxFlag($flag)) {
            $version = self::extractSingboxVersion($flag);
            if (strpos($flag, 'sing-box-old') !== false || ($version !== null && version_compare($version, '1.12.0', '<'))) {
                return new SingboxOld($user, $servers);
            }
            return new Singbox($user, $servers, ['version' => $version ?? '1.12.0']);
        }

        if ($flag !== '') {
            $this->setSubscribeInfoToServers($servers, $user);
            foreach (self::CLIENT_ROUTES as [$needle, $protocolClass]) {
                if (strpos($flag, $needle) !== false) {
                    return new $protocolClass($user, $servers);
                }
            }
        }

        return new General($user, $servers);
    }

    public static function isSingboxFlag(string $flag): bool
    {
        return strpos($flag, 'sing') !== false
            || (bool)preg_match('/(?:^|[\s\/])(sfa|sfm|sfi)(?:$|[\s\/])/i', $flag);
    }

    public static function extractSingboxVersion(string $flag): ?string
    {
        if (preg_match('/sing-box[\s\/]+([0-9]+(?:\.[0-9]+)*)/i', $flag, $matches)) {
            return $matches[1];
        }
        if (preg_match('/\b(?:sfa|sfm|sfi)[\s\/]+([0-9]+(?:\.[0-9]+)*)/i', $flag, $matches)) {
            return $matches[1];
        }
        return null;
    }

    private function setSubscribeInfoToServers(&$servers, $user)
    {
        if (!isset($servers[0])) return;
        if (!(int)config('v2board.show_info_to_server_enable', 0)) return;
        $useTraffic = $user['u'] + $user['d'];
        $totalTraffic = $user['transfer_enable'];
        $remainingTraffic = Helper::trafficConvert($totalTraffic - $useTraffic);
        $expiredDate = $user['expired_at'] ? date('Y-m-d', $user['expired_at']) : '长期有效';
        $userService = new UserService();
        $resetDay = $userService->getResetDay($user);
        array_unshift($servers, array_merge($servers[0], [
            'name' => "套餐到期：{$expiredDate}",
        ]));
        if ($resetDay) {
            array_unshift($servers, array_merge($servers[0], [
                'name' => "距离下次重置剩余：{$resetDay} 天",
            ]));
        }
        array_unshift($servers, array_merge($servers[0], [
            'name' => "剩余流量：{$remainingTraffic}",
        ]));
    }
}
