<?php

namespace App\Models;

use App\Models\Concerns\InvalidatesServerCache;
use Illuminate\Database\Eloquent\Model;

class ServerVless extends Model
{
    use InvalidatesServerCache;
    protected $table = 'v2_server_vless';
    protected $dateFormat = 'U';
    protected $guarded = ['id'];
    protected $casts = [
        'created_at' => 'timestamp',
        'updated_at' => 'timestamp',
        'group_id' => 'array',
        'route_id' => 'array',
        'tls_settings' => 'array',
        'network_settings' => 'array',
        'encryption_settings' => 'array',
        'tags' => 'array'
    ];
}
