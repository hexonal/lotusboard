<?php

namespace App\Http\Controllers\V1\Admin\Server;

use App\Http\Controllers\Controller;
use App\Models\ServerHysteria;
use App\Utils\Helper;
use Illuminate\Http\Request;

class HysteriaController extends Controller
{
    public function save(Request $request)
    {
        $params = $request->validate([
            'show' => '',
            'name' => 'required',
            'version' => 'required|in:1,2',
            'group_id' => 'required|array',
            'route_id' => 'nullable|array',
            'parent_id' => 'nullable|integer',
            'host' => 'required',
            'port' => 'required',
            'server_port' => 'required',
            'tags' => 'nullable|array',
            'rate' => 'required|numeric',
            'up_mbps' => 'nullable|numeric',
            'down_mbps' => 'nullable|numeric',
            'ignore_client_bandwidth' => 'nullable|boolean',
            'obfs' => 'nullable',
            'obfs_password' => 'nullable',
            'server_name' => 'nullable',
            'insecure' => 'required|in:0,1'
        ]);

        if (!isset($params['up_mbps'])) {
            $params['up_mbps'] = 0;
        }
        if (!isset($params['down_mbps'])) {
            $params['down_mbps'] = 0;
        }
        if ($request->has('ignore_client_bandwidth')) {
            $params['ignore_client_bandwidth'] = filter_var($params['ignore_client_bandwidth'], FILTER_VALIDATE_BOOLEAN) ? 1 : 0;
        } else {
            unset($params['ignore_client_bandwidth']);
        }

        $isEdit = (bool)$request->input('id');
        $existing = $isEdit ? ServerHysteria::find($request->input('id')) : null;
        if ($isEdit && !$existing) {
            abort(404, '服务器不存在');
        }

        // 只在请求显式包含 obfs key 时才规范化 obfs_password,
        // 避免编辑表单未传 obfs 字段时把现网 obfs/obfs_password 清空
        if ($request->has('obfs')) {
            if (isset($params['obfs'])) {
                if (!isset($params['obfs_password'])) {
                    $params['obfs_password'] = $existing->obfs_password ?? \Illuminate\Support\Str::random(16);
                }
            } else {
                $params['obfs_password'] = null;
            }
        }

        if ($isEdit) {
            try {
                $existing->update($params);
            } catch (\Exception $e) {
                abort(500, '保存失败');
            }
            return response([
                'data' => true
            ]);
        }

        if (!ServerHysteria::create($params)) {
            abort(500, '创建失败');
        }

        return response([
            'data' => true
        ]);
    }

    public function drop(Request $request)
    {
        $request->validate(['id' => 'required|integer']);
        $server = ServerHysteria::find($request->input('id'));
        if (!$server) {
            abort(404, '节点ID不存在');
        }
        return response([
            'data' => $server->delete()
        ]);
    }

    public function update(Request $request)
    {
        $request->validate(['id' => 'required|integer']);
        $request->validate([
            'show' => 'in:0,1'
        ], [
            'show.in' => '显示状态格式不正确'
        ]);
        $params = $request->only([
            'show',
        ]);

        $server = ServerHysteria::find($request->input('id'));

        if (!$server) {
            abort(500, '该服务器不存在');
        }
        try {
            $server->update($params);
        } catch (\Exception $e) {
            abort(500, '保存失败');
        }

        return response([
            'data' => true
        ]);
    }

    public function copy(Request $request)
    {
        $request->validate(['id' => 'required|integer']);
        $server = ServerHysteria::find($request->input('id'));
        if (!$server) {
            abort(404, '服务器不存在');
        }
        $data = $server->toArray();
        unset($data['id'], $data['created_at'], $data['updated_at'], $data['parent_id'], $data['sort']);
        if (!empty($data['name'])) $data['name'] .= ' (copy)';
        $data['show'] = 0;
        if (!ServerHysteria::create($data)) {
            abort(500, '复制失败');
        }

        return response([
            'data' => true
        ]);
    }
}
