<?php

namespace App\Providers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Laravel\Horizon\Horizon;
use Laravel\Horizon\HorizonApplicationServiceProvider;

class HorizonServiceProvider extends HorizonApplicationServiceProvider
{
    /**
     * Bootstrap any application services.
     *
     * @return void
     */
    public function boot()
    {
        parent::boot();

        // Horizon::routeSmsNotificationsTo('15556667777');
        // Horizon::routeMailNotificationsTo('example@example.com');
        // Horizon::routeSlackNotificationsTo('slack-webhook-url', '#channel');

        // Horizon::night();
    }

    /**
     * Configure Horizon authorization so `/monitor*` ALWAYS requires an authenticated
     * admin injected by the `admin` middleware — eliminating both the `APP_ENV=local`
     * auto-allow bypass and 403 breakage when switching production to `APP_ENV=production`.
     *
     * @return void
     */
    protected function authorization()
    {
        Horizon::auth(function ($request) {
            return is_array($request->user) && !empty($request->user['is_admin']);
        });
    }

    /**
     * Register the Horizon gate.
     *
     * @return void
     */
    protected function gate()
    {
        Gate::define('viewHorizon', function ($user = null) {
            return is_array($user) ? !empty($user['is_admin']) : (!empty($user->is_admin));
        });
    }
}
