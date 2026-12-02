<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;

class TrafficUpdate extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'traffic:update';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = '流量更新任务';

    /**
     * Create a new command instance.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
    }

    /**
     * Execute the console command.
     *
     * @return mixed
     */
    public function handle()
    {
        ini_set('memory_limit', -1);
        if (Redis::exists('traffic_reset_lock')) {
            return;
        }

        $uploads = $this->drainHash('v2board_upload_traffic');
        $downloads = $this->drainHash('v2board_download_traffic');
        if (empty($uploads) && empty($downloads)) {
            return;
        }

        $allIds = array_values(array_unique(array_merge(array_keys($uploads), array_keys($downloads))));
        sort($allIds, SORT_NUMERIC);
        if (empty($allIds)) {
            return;
        }

        $time = time();
        foreach (array_chunk($allIds, 500) as $chunkIds) {
            $casesU = [];
            $casesD = [];
            $validIds = [];

            foreach ($chunkIds as $uid) {
                $uid = (int)$uid;
                if ($uid <= 0) {
                    continue;
                }
                $upload = (int)($uploads[$uid] ?? 0);
                $download = (int)($downloads[$uid] ?? 0);
                if ($upload <= 0 && $download <= 0) {
                    continue;
                }
                $casesU[] = "WHEN {$uid} THEN {$upload}";
                $casesD[] = "WHEN {$uid} THEN {$download}";
                $validIds[] = $uid;
            }

            if (empty($validIds)) {
                continue;
            }

            $idListStr = implode(',', $validIds);
            $casesUStr = implode(' ', $casesU);
            $casesDStr = implode(' ', $casesD);
            $sql = "UPDATE v2_user SET u = u + CASE id {$casesUStr} ELSE 0 END, d = d + CASE id {$casesDStr} ELSE 0 END, t = ?, updated_at = ? WHERE id IN ({$idListStr})";

            try {
                DB::beginTransaction();
                DB::statement($sql, [$time, $time]);
                DB::commit();
            } catch (\Throwable $e) {
                DB::rollBack();
                foreach ($validIds as $uid) {
                    if (!empty($uploads[$uid])) {
                        Redis::hincrby('v2board_upload_traffic', $uid, (int)$uploads[$uid]);
                    }
                    if (!empty($downloads[$uid])) {
                        Redis::hincrby('v2board_download_traffic', $uid, (int)$downloads[$uid]);
                    }
                }
                \Log::error('流量更新失败: ' . $e->getMessage());
            }
        }
    }

    /**
     * Atomically read and delete a Redis hash so concurrent TrafficFetchJob increments are never lost.
     */
    private function drainHash(string $key): array
    {
        $lua = <<<'LUA'
local data = redis.call('HGETALL', KEYS[1])
if #data > 0 then
    redis.call('DEL', KEYS[1])
end
return data
LUA;
        $raw = Redis::eval($lua, 1, $key);
        if (!is_array($raw) || empty($raw)) {
            return [];
        }

        $result = [];
        // Redis Lua HGETALL returns a flat [k1, v1, k2, v2, ...] list; also tolerate associative arrays in tests.
        $isList = array_keys($raw) === range(0, count($raw) - 1);
        if ($isList) {
            $count = count($raw);
            for ($i = 0; $i + 1 < $count; $i += 2) {
                $uid = $raw[$i];
                $val = (int)$raw[$i + 1];
                if (is_numeric($uid) && $val > 0) {
                    $result[(int)$uid] = $val;
                }
            }
        } else {
            foreach ($raw as $uid => $val) {
                $val = (int)$val;
                if (is_numeric($uid) && $val > 0) {
                    $result[(int)$uid] = $val;
                }
            }
        }

        return $result;
    }
}
