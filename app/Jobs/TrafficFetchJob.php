<?php

namespace App\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Redis;

class TrafficFetchJob implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;
    protected $data;
    protected $server;
    protected $protocol;

    public $tries = 3;
    public $timeout = 10;

    /**
     * Create a new job instance.
     *
     * @return void
     */
    public function __construct(array $data, array $server, $protocol)
    {
        $this->onQueue('traffic_fetch');
        $this->data = $data;
        $this->server = $server;
        $this->protocol = $protocol;
    }

    /**
     * Execute the job using a single Redis pipeline round-trip.
     *
     * @return void
     */
    public function handle()
    {
        $rate = (float)($this->server['rate'] ?? 1);
        $updates = [];
        foreach ($this->data as $userId => $traffic) {
            if (!is_numeric($userId) || !is_array($traffic) || count($traffic) < 2) {
                continue;
            }
            $u = (int)round(((float)$traffic[0]) * $rate);
            $d = (int)round(((float)$traffic[1]) * $rate);
            if ($u > 0 || $d > 0) {
                $updates[(int)$userId] = [$u, $d];
            }
        }
        if (empty($updates)) {
            return;
        }

        Redis::pipeline(function ($pipe) use ($updates) {
            foreach ($updates as $uid => [$u, $d]) {
                if ($u > 0) {
                    $pipe->hincrby('v2board_upload_traffic', $uid, $u);
                }
                if ($d > 0) {
                    $pipe->hincrby('v2board_download_traffic', $uid, $d);
                }
            }
        });
    }
}
