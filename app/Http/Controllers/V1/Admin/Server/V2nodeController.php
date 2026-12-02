<?php

namespace App\Http\Controllers\V1\Admin\Server;

use App\Http\Controllers\Controller;
use App\Models\ServerV2node;
use Illuminate\Http\Request;
use ParagonIE_Sodium_Compat as SodiumCompat;
use App\Utils\Helper;

class V2nodeController extends Controller
{
    public const ALLOWED_SHADOWSOCKS_CIPHERS = [
        'aes-128-gcm',
        'aes-192-gcm',
        'aes-256-gcm',
        'chacha20-ietf-poly1305',
        '2022-blake3-aes-128-gcm',
        '2022-blake3-aes-256-gcm',
    ];

    public function save(Request $request)
    {
        $params = $request->validate([
            'group_id' => 'required',
            'route_id' => 'nullable|array',
            'name' => 'required',
            'parent_id' => 'nullable|integer',
            'host' => 'required',
            'listen_ip' => 'nullable',
            'port' => 'required',
            'server_port' => 'required',
            'protocol' => 'required|in:shadowsocks,vmess,vless,trojan,tuic,hysteria2,anytls',
            'tls' => 'required|in:0,1,2',
            'tls_settings' => 'nullable|array',
            'flow' => 'nullable|in:xtls-rprx-vision',
            'network' => 'required|in:tcp,ws,grpc,http,httpupgrade,xhttp',
            'network_settings' => 'nullable|array',
            'trusted_x_forwarded_for' => 'nullable',
            'quic_params' => 'nullable|array',
            'bbr_profile' => 'nullable|in:conservative,standard,aggressive',
            'session_resumption' => 'nullable|boolean',
            'hop_interval' => 'nullable|integer|min:5',
            'cwnd' => 'nullable|integer|min:1',
            'tfo' => 'nullable|boolean',
            'udp_over_tcp' => 'nullable|boolean',
            'min_idle_session' => 'nullable|integer|min:0',
            'idle_session_timeout' => 'nullable|integer|min:5',
            'idle_session_check_interval' => 'nullable|integer|min:5',
            'encryption' => 'nullable',
            'encryption_settings' => 'nullable|array',
            'finalmask_tcp' => 'nullable|in:xmc',
            'finalmask_tcp_settings' => 'nullable|array',
            'disable_sni' => 'required|in:0,1',
            'udp_relay_mode' => 'nullable',
            'zero_rtt_handshake' => 'required|in:0,1',
            'congestion_control' => 'nullable',
            'cipher' => 'nullable',
            'up_mbps' => 'nullable|numeric',
            'down_mbps' => 'nullable|numeric',
            'ignore_client_bandwidth' => 'nullable|boolean',
            'obfs' => 'nullable',
            'obfs_password' => 'nullable',
            'padding_scheme' => 'nullable',
            'tags' => 'nullable|array',
            'rate' => 'required',
            'show' => 'nullable|in:0,1',
            'sort' => 'nullable'
        ]);
        if ($params['network'] === 'http' && $params['protocol'] !== 'shadowsocks') {
            abort(422, '仅 shadowsocks 协议支持 network=http');
        }
        if ($params['protocol'] === 'anytls' && (int)$params['tls'] === 0) {
            $params['tls'] = 1;
        }
        if (in_array($params['protocol'], ['hysteria2', 'trojan', 'tuic'], true)) {
            $params['tls'] = 1;
        }
        if (isset($params['tls']) && (int)$params['tls'] === 2) {
            $keyPair = SodiumCompat::crypto_box_keypair();
            $params['tls_settings'] = $params['tls_settings'] ?? [];
            if (!isset($params['tls_settings']['public_key'])) {
                $params['tls_settings']['public_key'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_publickey($keyPair));
            }
            if (!isset($params['tls_settings']['private_key'])) {
                $params['tls_settings']['private_key'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_secretkey($keyPair));
            }
            if (!isset($params['tls_settings']['short_id'])) {
                $params['tls_settings']['short_id'] = substr(sha1($params['tls_settings']['private_key']), 0, 8);
            }
            if (!isset($params['tls_settings']['server_port'])) {
                $params['tls_settings']['server_port'] = "443";
            }
        }
        $topLevelSessionResumption = array_key_exists('session_resumption', $params) ? $params['session_resumption'] : null;
        unset($params['session_resumption']);
        if ($topLevelSessionResumption !== null) {
            $params['tls_settings'] = is_array($params['tls_settings'] ?? null) ? $params['tls_settings'] : [];
            $params['tls_settings']['session_resumption'] = filter_var($topLevelSessionResumption, FILTER_VALIDATE_BOOLEAN);
        }
        if (isset($params['tls_settings']) && is_array($params['tls_settings'])) {
            $params['tls_settings'] = self::normalizeTlsSettings($params['tls_settings']);
        }
        if (isset($params['tls_settings']) && !empty($params['tls_settings']['ech']) && $params['tls_settings']['ech'] === 'custom') {
            if (empty($params['tls_settings']['ech_server_name'])) {
                $params['tls_settings']['ech'] = '';
            } else {
                $outerSni = $params['tls_settings']['ech_server_name'];
                if (empty($params['tls_settings']['ech_key']) || empty($params['tls_settings']['ech_config'])) {
                    $echPair = Helper::generateEchKeyPair($outerSni);
                    if (empty($params['tls_settings']['ech_key'])) {
                        $params['tls_settings']['ech_key'] = $echPair['ech_key'];
                    }
                    if (empty($params['tls_settings']['ech_config'])) {
                        $params['tls_settings']['ech_config'] = $echPair['ech_config'];
                    }
                }
            }
        }
        $topLevelTrustedXff = $params['trusted_x_forwarded_for'] ?? null;
        $topLevelQuicParams = is_array($params['quic_params'] ?? null) ? $params['quic_params'] : null;
        $topLevelBbrProfile = $params['bbr_profile'] ?? null;
        $topLevelNetKnobs = [];
        foreach (['hop_interval', 'cwnd', 'tfo', 'udp_over_tcp', 'min_idle_session', 'idle_session_timeout', 'idle_session_check_interval'] as $knob) {
            if (array_key_exists($knob, $params) && $params[$knob] !== null && $params[$knob] !== '') {
                $topLevelNetKnobs[$knob] = in_array($knob, ['tfo', 'udp_over_tcp'], true)
                    ? filter_var($params[$knob], FILTER_VALIDATE_BOOLEAN)
                    : (int)$params[$knob];
            }
            unset($params[$knob]);
        }
        unset($params['trusted_x_forwarded_for'], $params['quic_params'], $params['bbr_profile']);
        if (isset($params['network_settings']) || $topLevelTrustedXff !== null || $topLevelQuicParams !== null || $topLevelBbrProfile !== null || !empty($topLevelNetKnobs)) {
            $ns = is_array($params['network_settings'] ?? null) ? $params['network_settings'] : [];
            if (isset($ns['acceptProxyProtocol'])) {
                $ns['acceptProxyProtocol'] = filter_var($ns['acceptProxyProtocol'], FILTER_VALIDATE_BOOLEAN);
            }
            $rawTrustedXff = $topLevelTrustedXff
                ?? ($ns['trusted_x_forwarded_for'] ?? ($ns['trustedXForwardedFor'] ?? null));
            unset($ns['trustedXForwardedFor']);
            if ($rawTrustedXff !== null) {
                $normalizedXff = self::normalizeStringList($rawTrustedXff);
                if (!empty($normalizedXff)) {
                    $ns['trusted_x_forwarded_for'] = $normalizedXff;
                } else {
                    unset($ns['trusted_x_forwarded_for']);
                }
            }
            foreach ($topLevelNetKnobs as $k => $v) {
                $ns[$k] = $v;
            }
            $mergedQuic = \App\Protocols\Support\ServerNormalizer::quicParams([
                'network_settings' => $ns,
                'quic_params' => $topLevelQuicParams ?? [],
                'bbr_profile' => $topLevelBbrProfile,
            ]);
            unset($ns['quicParams']);
            if (!empty($mergedQuic)) {
                $ns['quic_params'] = $mergedQuic;
            }
            $params['network_settings'] = $ns;
        }
        if ($params['network'] !== 'tcp' && (($params['encryption'] ?? '') !== 'mlkem768x25519plus')) {
            $params['flow'] = null;
        }
        if ($params['network'] == 'xhttp' && isset($params['network_settings'])) {
            $ns = $params['network_settings'];
            if (isset($ns['extra']) && is_array($ns['extra'])) {
                $extra = $ns['extra'];
                if (isset($extra['xPaddingObfsMode'])) {
                    $extra['xPaddingObfsMode'] = filter_var($extra['xPaddingObfsMode'], FILTER_VALIDATE_BOOLEAN);
                }
                if (isset($extra['noGRPCHeader'])) {
                    $extra['noGRPCHeader'] = filter_var($extra['noGRPCHeader'], FILTER_VALIDATE_BOOLEAN);
                }
                if (isset($extra['noSSEHeader'])) {
                    $extra['noSSEHeader'] = filter_var($extra['noSSEHeader'], FILTER_VALIDATE_BOOLEAN);
                }
                if (isset($extra['scMaxBufferedPosts'])) {
                    $extra['scMaxBufferedPosts'] = (int)$extra['scMaxBufferedPosts'];
                }
                if (isset($extra['xmux']) && is_array($extra['xmux'])) {
                    $xmux = $extra['xmux'];
                    if (isset($xmux['hKeepAlivePeriod'])) {
                        $xmux['hKeepAlivePeriod'] = (int)$xmux['hKeepAlivePeriod'];
                    }
                    $extra['xmux'] = $xmux;
                }
                if (isset($extra['downloadSettings']) && is_array($extra['downloadSettings'])) {
                    $downloadSettings = $extra['downloadSettings'];
                    if (isset($downloadSettings['port'])) {
                        $downloadSettings['port'] = (int)$downloadSettings['port'];
                    }
                    $extra['downloadSettings'] = $downloadSettings;
                }
                $ns['extra'] = $extra;
            }
            $params['network_settings'] = $ns;
        }
        if (isset($params['encryption']) && $params['encryption'] == 'mlkem768x25519plus') {
            $keyPair = SodiumCompat::crypto_box_keypair();
            $params['encryption_settings'] = $params['encryption_settings'] ?? [];
            if (!isset($params['encryption_settings']['mode'])) {
                $params['encryption_settings']['mode'] = 'native';
            }
            if (isset($params['encryption_settings']['rtt'])) {
                if ($params['encryption_settings']['rtt'] == '1rtt') {
                    $params['encryption_settings']['ticket'] = '0s';
                }
            } else {
                $params['encryption_settings']['rtt'] = '0rtt';
                $params['encryption_settings']['ticket'] = '600s';
            }
            if (!isset($params['encryption_settings']['private_key'])) {
                $params['encryption_settings']['private_key'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_secretkey($keyPair));
            }
            if (!isset($params['encryption_settings']['password'])) {
                $params['encryption_settings']['password'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_publickey($keyPair));
            }
        }
        if (($params['finalmask_tcp'] ?? null) === 'xmc') {
            if ($params['network'] !== 'tcp') {
                abort(422, 'finalmask_tcp=xmc 需要 network=tcp');
            }
            $params['finalmask_tcp_settings'] = $params['finalmask_tcp_settings'] ?? [];
            if (empty($params['finalmask_tcp_settings']['password'])) {
                // xray-core 的 XMC.Build() 对空密码是硬报错的——这是真正的
                // 预共享密钥（类似 REALITY 的 private_key），不是随便填的
                // 混淆密码，所以这里跟 tls_settings/private_key 一样自动生成，
                // 不能留空。hostname/usernames 留给 xray-core 自己的默认值
                // （usernames 为空时用 "Dream"；hostname 服务端不校验）。
                $params['finalmask_tcp_settings']['password'] = \Illuminate\Support\Str::random(32);
            } elseif (strlen($params['finalmask_tcp_settings']['password']) < 16) {
                // xmc 的 RSA 公钥是密码的确定性纯函数，且在密码校验之前就
                // 明文发给任何未认证连接——捕获一次握手即可完全离线、不限
                // 次数地枚举密码候选（这一点 xray-core 上游 PR#6210 本身
                // 就是这么设计的，不是我们能单方面改协议修复的）。这个字段
                // 的强度要求等同私钥口令，不是普通混淆密码，手动填短密码
                // 直接拒绝，逼着用自动生成的随机值。
                abort(422, 'finalmask_tcp_settings.password 至少需要 16 个字符（该密码的公钥会在认证前明文暴露，强度要求等同私钥口令，建议留空让系统自动生成）');
            }
        } else {
            $params['finalmask_tcp'] = null;
            $params['finalmask_tcp_settings'] = null;
        }

        if (isset($params['padding_scheme'])) {
            $params['padding_scheme'] = json_decode($params['padding_scheme']);
        }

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
        $existing = $isEdit ? ServerV2node::find($request->input('id')) : null;
        if ($isEdit && !$existing) {
            abort(404, '服务器不存在');
        }

        // 仅当请求显式包含 obfs key 时才规范化 obfs_password
        if ($request->has('obfs')) {
            if (isset($params['obfs'])) {
                if (!isset($params['obfs_password'])) {
                    $params['obfs_password'] = $existing->obfs_password ?? \Illuminate\Support\Str::random(16);
                }
            } else {
                $params['obfs_password'] = null;
            }
        }

        if ($params['protocol'] === 'shadowsocks') {
            if (empty($params['cipher'])) {
                $params['cipher'] = 'aes-128-gcm';
            } elseif (!in_array($params['cipher'], self::ALLOWED_SHADOWSOCKS_CIPHERS, true)) {
                abort(422, '不支持的 Shadowsocks 加密方式（多用户 SS-2022 仅支持 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm）');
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

        if (!ServerV2node::create($params)) {
            abort(500, '创建失败');
        }
        return response([
            'data' => true
        ]);
    }

    public function drop(Request $request)
    {
        $request->validate(['id' => 'required|integer']);
        $server = ServerV2node::find($request->input('id'));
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
        $params = $request->validate([
            'show' => 'nullable|in:0,1',
        ]);

        $server = ServerV2node::find($request->input('id'));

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
        $server = ServerV2node::find($request->input('id'));
        if (!$server) {
            abort(404, '服务器不存在');
        }
        $data = $server->toArray();
        unset($data['id'], $data['created_at'], $data['updated_at'], $data['parent_id'], $data['sort']);
        if (!empty($data['name'])) $data['name'] .= ' (copy)';
        $data['show'] = 0;
        if (!ServerV2node::create($data)) {
            abort(500, '复制失败');
        }

        return response([
            'data' => true
        ]);
    }

    public static function normalizeTlsSettings(array $tlsSettings): array
    {
        foreach (['server_names', 'short_ids', 'alpn'] as $listKey) {
            if (array_key_exists($listKey, $tlsSettings)) {
                $list = self::normalizeStringList($tlsSettings[$listKey]);
                if (!empty($list)) {
                    $tlsSettings[$listKey] = $list;
                } else {
                    unset($tlsSettings[$listKey]);
                }
            }
        }

        if (array_key_exists('reject_unknown_sni', $tlsSettings) && $tlsSettings['reject_unknown_sni'] !== null) {
            $tlsSettings['reject_unknown_sni'] = filter_var($tlsSettings['reject_unknown_sni'], FILTER_VALIDATE_BOOLEAN);
        }

        foreach (['session_resumption', 'sessionResumption', 'enableSessionResumption'] as $srKey) {
            if (array_key_exists($srKey, $tlsSettings) && $tlsSettings[$srKey] !== null && $tlsSettings[$srKey] !== '') {
                $val = filter_var($tlsSettings[$srKey], FILTER_VALIDATE_BOOLEAN);
                unset($tlsSettings['sessionResumption'], $tlsSettings['enableSessionResumption']);
                $tlsSettings['session_resumption'] = $val;
                break;
            }
        }

        foreach (['xver', 'max_time_diff'] as $intKey) {
            if (array_key_exists($intKey, $tlsSettings) && $tlsSettings[$intKey] !== '' && $tlsSettings[$intKey] !== null) {
                $tlsSettings[$intKey] = (int)$tlsSettings[$intKey];
            }
        }

        foreach (['mldsa65Seed', 'mldsa65_seed', 'mldsa65Verify', 'mldsa65_verify', 'spider_x', 'spx', 'min_client_ver', 'max_client_ver', 'min_version'] as $strKey) {
            if (array_key_exists($strKey, $tlsSettings) && is_string($tlsSettings[$strKey])) {
                $trimmed = trim($tlsSettings[$strKey]);
                if ($trimmed === '') {
                    unset($tlsSettings[$strKey]);
                } else {
                    $tlsSettings[$strKey] = $trimmed;
                }
            }
        }

        return $tlsSettings;
    }

    /**
     * @param mixed $value
     * @return string[]
     */
    public static function normalizeStringList($value): array
    {
        if (is_string($value)) {
            $value = preg_split('/[\s,]+/', $value) ?: [];
        }
        if (!is_array($value)) {
            return [];
        }
        $result = [];
        foreach ($value as $item) {
            if (!is_scalar($item)) {
                continue;
            }
            $trimmed = trim((string)$item);
            if ($trimmed !== '') {
                $result[] = $trimmed;
            }
        }
        return array_values(array_unique($result));
    }
}
