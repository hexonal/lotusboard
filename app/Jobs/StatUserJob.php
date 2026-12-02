<?php

namespace App\Jobs;

use App\Models\StatServer;
use App\Models\StatUser;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\DB;

class StatUserJob implements ShouldQueue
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
        $this->data =$data;
        $this->server = $server;
        $this->protocol = $protocol;
        $this->recordType = $recordType;
    }

    /**
     * Execute the job.
     *
     * @return void
     */
    public function handle()
    {
        $recordAt = strtotime(date('Y-m-d'));
        $serverRate = (float)($this->server['rate'] ?? 1);
        $now = time();

        $rows = [];
        foreach ($this->data as $userId => $trafficData) {
            if (!is_numeric($userId) || !is_array($trafficData) || count($trafficData) < 2) {
                continue;
            }
            $u = (int)$trafficData[0];
            $d = (int)$trafficData[1];
            if ($u <= 0 && $d <= 0) {
                continue;
            }
            $rows[(int)$userId] = [
                'user_id' => (int)$userId,
                'server_rate' => $serverRate,
                'u' => $u,
                'd' => $d,
                'record_type' => $this->recordType,
                'record_at' => $recordAt,
                'created_at' => $now,
                'updated_at' => $now,
            ];
        }

        if (empty($rows)) {
            return;
        }

        // Sort by user_id to keep lock acquisition order deterministic across concurrent workers.
        ksort($rows, SORT_NUMERIC);
        $chunks = array_chunk(array_values($rows), 500);

        $attempt = 0;
        $maxAttempts = 3;
        while ($attempt < $maxAttempts) {
            try {
                DB::beginTransaction();
                foreach ($chunks as $chunk) {
                    $placeholders = [];
                    $bindings = [];
                    foreach ($chunk as $row) {
                        $placeholders[] = '(?, ?, ?, ?, ?, ?, ?, ?)';
                        $bindings[] = $row['user_id'];
                        $bindings[] = $row['server_rate'];
                        $bindings[] = $row['u'];
                        $bindings[] = $row['d'];
                        $bindings[] = $row['record_type'];
                        $bindings[] = $row['record_at'];
                        $bindings[] = $row['created_at'];
                        $bindings[] = $row['updated_at'];
                    }
                    $sql = 'INSERT INTO v2_stat_user (user_id, server_rate, u, d, record_type, record_at, created_at, updated_at) VALUES '
                        . implode(', ', $placeholders)
                        . ' ON DUPLICATE KEY UPDATE u = u + VALUES(u), d = d + VALUES(d), updated_at = VALUES(updated_at)';
                    DB::statement($sql, $bindings);
                }
                DB::commit();
                return;
            } catch (\Throwable $e) {
                DB::rollBack();
                $msg = $e->getMessage();
                if (strpos($msg, '40001') !== false || stripos($msg, 'deadlock') !== false) {
                    $attempt++;
                    if ($attempt < $maxAttempts) {
                        sleep((int)pow(2, $attempt));
                        continue;
                    }
                }
                throw new \RuntimeException('用户统计数据失败: ' . $msg, 0, $e);
            }
        }
    }
}
