<?php

namespace App\Models\Concerns;

use App\Services\ServerService;

trait InvalidatesServerCache
{
    public static function bootInvalidatesServerCache(): void
    {
        static::saved(static function () {
            ServerService::invalidateServerCache();
        });
        static::deleted(static function () {
            ServerService::invalidateServerCache();
        });
    }
}
