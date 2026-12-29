<?php
namespace App\Http\Routes\V1;

use Illuminate\Contracts\Routing\Registrar;

class ClientRoute
{
    public function map(Registrar $router)
    {
        $router->group([
            'prefix' => 'client',
        ], function ($router) {
            // Rate-limit BEFORE `client` middleware so invalid-token floods are rejected
            // without hitting remote MySQL and saturating PHP-FPM workers.
            if (empty(config('v2board.subscribe_path'))) {
                $router->get('/subscribe', 'V1\\Client\\ClientController@subscribe')
                    ->middleware(['throttle:60,1,client_subscribe', 'client']);
            }
            // App
            $router->get('/app/getConfig', 'V1\\Client\\AppController@getConfig')
                ->middleware(['throttle:60,1,client_app', 'client']);
            $router->get('/app/getVersion', 'V1\\Client\\AppController@getVersion')
                ->middleware(['throttle:60,1,client_app', 'client']);
        });
    }
}
