<?php

namespace App\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\DB;

class StatServerJob implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    protected $data;
    protected $server;
    protected $protocol;
    protected $recordType;

    public $tries = 3;
    public $timeout = 60;

    /**
     * Create a new job instance.
     *
     * @return void
     */
    public function __construct(array $data, array $server, $protocol, $recordType = 'd')
    {
        $this->onQueue('stat');
        $this->data = $data;
        $this->server = $server;
        $this->protocol = $protocol;
        $this->recordType = $recordType;
    }

    /**
     * Execute the job using a single lock-free atomic upsert (relies on UNIQUE KEY server_id_server_type_record_at).
     *
     * @return void
     */
    public function handle()
    {
        $recordAt = strtotime(date('Y-m-d'));
        $now = time();
        $u = 0;
        $d = 0;

        foreach ($this->data as $traffic) {
            if (!is_array($traffic) || count($traffic) < 2) {
                continue;
            }
            $u += max(0, (int)$traffic[0]);
            $d += max(0, (int)$traffic[1]);
        }

        if ($u <= 0 && $d <= 0) {
            return;
        }

        try {
            DB::statement(
                'INSERT INTO `v2_stat_server` (`server_id`, `server_type`, `u`, `d`, `record_type`, `record_at`, `created_at`, `updated_at`) '
                . 'VALUES (?, ?, ?, ?, ?, ?, ?, ?) '
                . 'ON DUPLICATE KEY UPDATE `u` = `u` + VALUES(`u`), `d` = `d` + VALUES(`d`), `updated_at` = VALUES(`updated_at`)',
                [
                    (int)$this->server['id'],
                    (string)$this->protocol,
                    $u,
                    $d,
                    (string)$this->recordType,
                    $recordAt,
                    $now,
                    $now,
                ]
            );
        } catch (\Throwable $e) {
            abort(500, '节点统计数据失败' . $e->getMessage());
        }
    }
}
