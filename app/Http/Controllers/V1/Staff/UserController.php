<?php

namespace App\Http\Controllers\V1\Staff;

use App\Http\Controllers\Controller;
use App\Http\Requests\Admin\UserSendMail;
use App\Http\Requests\Staff\UserUpdate;
use App\Jobs\SendEmailJob;
use App\Models\Plan;
use App\Models\User;
use App\Services\AuthService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;

class UserController extends Controller
{
    private const ALLOWED_FILTER_KEYS = [
        'id',
        'email',
        'plan_id',
        'group_id',
        'transfer_enable',
        'd',
        'u',
        'banned',
        'expired_at',
        'invite_by_email',
        'remarks',
    ];

    private const ALLOWED_FILTER_CONDITIONS = [
        '=',
        '!=',
        '>',
        '>=',
        '<',
        '<=',
        'like',
        '模糊',
    ];

    private function filter(Request $request, $builder): void
    {
        $filters = $request->input('filter');
        if (!is_array($filters)) {
            return;
        }
        foreach ($filters as $filter) {
            if (!is_array($filter) || !isset($filter['key'], $filter['condition'])) {
                continue;
            }
            $key = (string)$filter['key'];
            $condition = (string)$filter['condition'];
            $value = $filter['value'] ?? null;
            if (!in_array($key, self::ALLOWED_FILTER_KEYS, true) || !in_array($condition, self::ALLOWED_FILTER_CONDITIONS, true)) {
                continue;
            }
            if ($condition === '模糊') {
                $condition = 'like';
                $value = "%{$value}%";
            }
            if ($key === 'd' || $key === 'transfer_enable') {
                $value = $value * 1073741824;
            }
            if ($key === 'invite_by_email') {
                $inviter = User::where('email', $condition, $value)->first();
                $builder->where('invite_user_id', isset($inviter->id) ? $inviter->id : 0);
                continue;
            }
            if ($key === 'plan_id' && $value == 'null') {
                $builder->whereNull('plan_id');
                continue;
            }
            $builder->where($key, $condition, $value);
        }
    }

    public function getUserInfoById(Request $request)
    {
        if (empty($request->input('id'))) {
            abort(500, '参数错误');
        }
        $user = User::where('is_admin', 0)
            ->where('id', $request->input('id'))
            ->where('is_staff', 0)
            ->first();
        if (!$user) abort(500, '用户不存在');
        return response([
            'data' => $user
        ]);
    }

    public function update(UserUpdate $request)
    {
        $params = $request->validated();
        // Enforce non-privileged target invariant: Staff must NEVER modify Admin or Staff accounts.
        $user = User::where('is_admin', 0)
            ->where('is_staff', 0)
            ->where('id', $request->input('id'))
            ->first();
        if (!$user) {
            abort(403, '无权操作该用户或用户不存在');
        }
        unset($params['is_admin'], $params['is_staff']);

        if (User::where('email', $params['email'])->first() && $user->email !== $params['email']) {
            abort(500, '邮箱已被使用');
        }
        $passwordChanged = isset($params['password']) && $params['password'] !== '';
        if ($passwordChanged) {
            $params['password'] = password_hash($params['password'], PASSWORD_DEFAULT);
            $params['password_algo'] = NULL;
            $params['password_salt'] = NULL;
        } else {
            unset($params['password']);
        }
        if (isset($params['plan_id'])) {
            $plan = Plan::find($params['plan_id']);
            if (!$plan) {
                abort(500, '订阅计划不存在');
            }
            $params['group_id'] = $plan->group_id;
        }
        $deviceLimitChanged = array_key_exists('device_limit', $params)
            && (int)$params['device_limit'] !== (int)$user->device_limit;
        $shouldRevokeSessions = $passwordChanged || (isset($params['banned']) && (int)$params['banned'] === 1);

        try {
            $user->update($params);
        } catch (\Exception $e) {
            abort(500, '保存失败');
        }
        if ($shouldRevokeSessions) {
            (new AuthService($user))->removeAllSession();
        }
        if ($deviceLimitChanged) {
            Cache::forget('DEVICE_LIMITED_USER_IDS_V1');
        }
        return response([
            'data' => true
        ]);
    }

    public function sendMail(UserSendMail $request)
    {
        $sortType = in_array($request->input('sort_type'), ['ASC', 'DESC'], true) ? $request->input('sort_type') : 'DESC';
        $sort = $request->input('sort') ? $request->input('sort') : 'created_at';
        $builder = User::where('is_admin', 0)->where('is_staff', 0)->orderBy($sort, $sortType);
        $this->filter($request, $builder);
        $users = $builder->get();
        foreach ($users as $user) {
            SendEmailJob::dispatch([
                'email' => $user->email,
                'subject' => $request->input('subject'),
                'template_name' => 'notify',
                'template_value' => [
                    'name' => config('v2board.app_name', 'V2Board'),
                    'url' => config('v2board.app_url'),
                    'content' => $request->input('content')
                ]
            ]);
        }

        return response([
            'data' => true
        ]);
    }

    public function ban(Request $request)
    {
        $sortType = in_array($request->input('sort_type'), ['ASC', 'DESC'], true) ? $request->input('sort_type') : 'DESC';
        $sort = $request->input('sort') ? $request->input('sort') : 'created_at';
        $builder = User::where('is_admin', 0)->where('is_staff', 0)->orderBy($sort, $sortType);
        $this->filter($request, $builder);
        try {
            $builder->each(function ($user) {
                (new AuthService($user))->removeAllSession();
            });
            $builder->update([
                'banned' => 1
            ]);
        } catch (\Exception $e) {
            abort(500, '处理失败');
        }

        return response([
            'data' => true
        ]);
    }
}
