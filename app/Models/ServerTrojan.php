<?php

namespace App\Models;

use App\Models\Concerns\InvalidatesServerCache;
use Illuminate\Database\Eloquent\Model;

class ServerTrojan extends Model
{
    use InvalidatesServerCache;
    protected $table = 'v2_server_trojan';
    protected $dateFormat = 'U';
    protected $guarded = ['id'];
    protected $casts = [
        'created_at' => 'timestamp',
        'updated_at' => 'timestamp',
        'group_id' => 'array',
        'route_id' => 'array',
        'network_settings' => 'array',
        'tags' => 'array'
    ];
}
