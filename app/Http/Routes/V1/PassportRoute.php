<?php
namespace App\Http\Routes\V1;

use Illuminate\Contracts\Routing\Registrar;

class PassportRoute
{
    public function map(Registrar $router)
    {
        $router->group([
            'prefix' => 'passport'
        ], function ($router) {
            // Auth (distinct throttle prefixes prevent bucket collisions in Laravel 8 ThrottleRequests)
            $router->post('/auth/register', 'V1\\Passport\\AuthController@register')
                ->middleware('throttle:5,1,passport_register');
            $router->post('/auth/login', 'V1\\Passport\\AuthController@login')
                ->middleware('throttle:10,1,passport_login');
            $router->get ('/auth/token2Login', 'V1\\Passport\\AuthController@token2Login')
                ->middleware('throttle:30,1,passport_misc');
            $router->post('/auth/forget', 'V1\\Passport\\AuthController@forget')
                ->middleware('throttle:5,1,passport_forget');
            $router->post('/auth/getQuickLoginUrl', 'V1\\Passport\\AuthController@getQuickLoginUrl')
                ->middleware('throttle:30,1,passport_misc');
            // Comm
            $router->post('/comm/sendEmailVerify', 'V1\\Passport\\CommController@sendEmailVerify')
                ->middleware('throttle:5,1,passport_email_verify');
            $router->post('/comm/pv', 'V1\\Passport\\CommController@pv')
                ->middleware('throttle:30,1,passport_misc');
        });
    }
}
