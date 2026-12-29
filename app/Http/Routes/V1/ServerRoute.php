<?php
namespace App\Http\Routes\V1;

use Illuminate\Contracts\Routing\Registrar;

class ServerRoute
{
    /**
     * Explicit static route whitelist replacing dynamic controller/action reflection.
     * Each controller constructor still verifies `v2board.server_token` via `hash_equals`.
     */
    public const STATIC_ROUTES = [
        '/UniProxy/user' => 'V1\\Server\\UniProxyController@user',
        '/UniProxy/push' => 'V1\\Server\\UniProxyController@push',
        '/UniProxy/alivelist' => 'V1\\Server\\UniProxyController@alivelist',
        '/UniProxy/alive' => 'V1\\Server\\UniProxyController@alive',
        '/UniProxy/config' => 'V1\\Server\\UniProxyController@config',
        '/Deepbwork/user' => 'V1\\Server\\DeepbworkController@user',
        '/Deepbwork/submit' => 'V1\\Server\\DeepbworkController@submit',
        '/Deepbwork/config' => 'V1\\Server\\DeepbworkController@config',
        '/ShadowsocksTidalab/user' => 'V1\\Server\\ShadowsocksTidalabController@user',
        '/ShadowsocksTidalab/submit' => 'V1\\Server\\ShadowsocksTidalabController@submit',
        '/TrojanTidalab/user' => 'V1\\Server\\TrojanTidalabController@user',
        '/TrojanTidalab/submit' => 'V1\\Server\\TrojanTidalabController@submit',
        '/TrojanTidalab/config' => 'V1\\Server\\TrojanTidalabController@config',
    ];

    public function map(Registrar $router)
    {
        $router->group([
            'prefix' => 'server'
        ], function ($router) {
            foreach (self::STATIC_ROUTES as $uri => $action) {
                $router->any($uri, $action);
            }
        });
    }
}
