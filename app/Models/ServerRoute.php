<?php

namespace App\Models;

use App\Models\Concerns\InvalidatesServerCache;
use Illuminate\Database\Eloquent\Model;

class ServerRoute extends Model
{
    use InvalidatesServerCache;
    protected $table = 'v2_server_route';
    protected $dateFormat = 'U';
    protected $guarded = ['id'];
    protected $casts = [
        'created_at' => 'timestamp',
        'updated_at' => 'timestamp',
    ];
}
