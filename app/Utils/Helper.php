<?php

namespace App\Utils;

use App\Models\User;
use App\Protocols\Support\ServerNormalizer;
use Illuminate\Support\Facades\Cache;
use ParagonIE_Sodium_Compat as SodiumCompat;

class Helper
{
    public static function uuidToBase64($uuid, $length)
    {
        return base64_encode(substr($uuid, 0, $length));
    }

    public static function getServerKey($timestamp, $length)
    {
        return base64_encode(substr(md5($timestamp), 0, $length));
    }

    public static function guid($format = false)
    {
        if (function_exists('com_create_guid') === true) {
            return md5(trim(com_create_guid(), '{}'));
        }
        $data = openssl_random_pseudo_bytes(16);
        $data[6] = chr(ord($data[6]) & 0x0f | 0x40); // set version to 0100
        $data[8] = chr(ord($data[8]) & 0x3f | 0x80); // set bits 6-7 to 10
        if ($format) {
            return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
        }
        return md5(vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4)) . '-' . time());
    }

    public static function generateOrderNo(): string
    {
        $randomChar = mt_rand(10000, 99999);
        return date('YmdHms') . substr(microtime(), 2, 6) . $randomChar;
    }

    public static function exchange($from, $to)
    {
        $fromCode = strtoupper(trim((string)$from));
        $toCode = strtoupper(trim((string)$to));
        if ($fromCode === '' || $toCode === '') {
            throw new \InvalidArgumentException('Currency codes must not be empty');
        }
        if ($fromCode === $toCode) {
            return 1.0;
        }

        $cacheKey = "EXCHANGE_RATE_{$fromCode}_{$toCode}";
        return Cache::remember($cacheKey, 3600, static function () use ($fromCode, $toCode) {
            $endpoint = trim((string)config('v2board.exchange_api_url', ''));
            if ($endpoint === '') {
                $endpoint = 'https://open.er-api.com/v6/latest/' . rawurlencode($fromCode);
            } else {
                $endpoint = str_replace(
                    ['{from}', '{to}'],
                    [rawurlencode($fromCode), rawurlencode($toCode)],
                    $endpoint
                );
            }

            $client = new \GuzzleHttp\Client([
                'timeout' => 5,
                'connect_timeout' => 3,
                'http_errors' => false,
            ]);
            $res = $client->get($endpoint);
            if ($res->getStatusCode() !== 200) {
                throw new \RuntimeException('Exchange rate API returned HTTP ' . $res->getStatusCode());
            }
            $data = json_decode((string)$res->getBody(), true);
            $rate = $data['rates'][$toCode] ?? null;
            if (!is_numeric($rate) || (float)$rate <= 0) {
                throw new \RuntimeException("Exchange rate unavailable for {$fromCode}->{$toCode}");
            }
            return (float)$rate;
        });
    }

    public static function randomChar($len, $special = false)
    {
        $chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
        if ($special) {
            $chars .= '!@#$?|{/:%^&*()-_[]}<>=+,.';
        }
        
        $str = '';
        $max = strlen($chars) - 1;
        for ($i = 0; $i < $len; $i++) {
            $str .= $chars[random_int(0, $max)];
        }
        return $str;
    }

    public static function multiPasswordVerify($algo, $salt, $password, $hash)
    {
        $hash = (string)$hash;
        switch ($algo) {
            case 'md5': return hash_equals($hash, md5((string)$password));
            case 'sha256': return hash_equals($hash, hash('sha256', (string)$password));
            case 'md5salt': return hash_equals($hash, md5((string)$password . (string)$salt));
            default: return password_verify((string)$password, $hash);
        }
    }

    public static function emailSuffixVerify($email, $suffixs)
    {
        $suffix = preg_split('/@/', $email)[1];
        if (!$suffix) return false;
        if (!is_array($suffixs)) {
            $suffixs = preg_split('/,/', $suffixs);
        }
        if (!in_array($suffix, $suffixs)) return false;
        return true;
    }

    public static function trafficConvert(int $byte)
    {
        $kb = 1024;
        $mb = 1048576;
        $gb = 1073741824;
        if ($byte > $gb) {
            return round($byte / $gb, 2) . ' GB';
        } else if ($byte > $mb) {
            return round($byte / $mb, 2) . ' MB';
        } else if ($byte > $kb) {
            return round($byte / $kb, 2) . ' KB';
        } else if ($byte < 0) {
            return 0;
        } else {
            return round($byte, 2) . ' B';
        }
    }

    public static function getSubscribeUrl($token)
    {
        $submethod = (int)config('v2board.show_subscribe_method', 0);
        $path = config('v2board.subscribe_path', '/api/v1/client/subscribe');
        if (empty($path)) {
            $path = '/api/v1/client/subscribe';
        } 
        $subscribeUrls = explode(',', (string)config('v2board.subscribe_url', ''));
        $subscribeUrl = $subscribeUrls[rand(0, count($subscribeUrls) - 1)];
        switch ($submethod) {
            case 0:
                $path = "{$path}?token={$token}";
                if ($subscribeUrl) return $subscribeUrl . $path;
                return url($path);
                break;
            case 1:
                $newtoken = Cache::get("otp_{$token}");
                if (!$newtoken) {
                    $newtoken = self::base64EncodeUrlSafe(random_bytes(24));
                    $added = Cache::add("otp_{$token}", $newtoken, 86400);
                    if ($added) {
                        Cache::put("otpn_{$newtoken}", $token, 86400);
                    } else {
                        $newtoken = Cache::get("otp_{$token}");
                    }
                }
                $path = "{$path}?token={$newtoken}";
                if ($subscribeUrl) return $subscribeUrl . $path;
                return url($path);
                break;
            case 2:
                $timestep = (int)config('v2board.show_subscribe_expire', 5) * 60;
                $counter = floor(time() / $timestep);
                $counterBytes = pack('N*', 0) . pack('N*', $counter);
                $hash = hash_hmac('sha1', $counterBytes, $token, false);
                $user = User::where('token', $token)->select('id')->first();
                $newtoken = self::base64EncodeUrlSafe("{$user->id}:{$hash}");

                $path = "{$path}?token={$newtoken}";
                if ($subscribeUrl) return $subscribeUrl . $path;
                return url($path);
                break;
        }
    }

    public static function randomPort($range) {
        $portRange = explode('-', (string)$range);
        if (count($portRange) < 2) {
            return (int)$portRange[0];
        }
        $min = (int)$portRange[0];
        $max = (int)$portRange[1];
        if ($min > $max) {
            [$min, $max] = [$max, $min];
        }
        return rand($min, $max);
    }

    public static function base64EncodeUrlSafe($data)
    {
        $encoded = base64_encode($data);
        return str_replace(['+', '/', '='], ['-', '_', ''], $encoded);
    }

    public static function base64DecodeUrlSafe($data)
    {
        $b64 = str_replace(['-', '_'], ['+', '/'], $data);
        $pad = 4 - (strlen($b64) % 4);
        if ($pad < 4) {
            $b64 .= str_repeat('=', $pad);
        }
        return base64_decode($b64);
    }

    public static function encodeURIComponent($str) {
        $revert = array('%21'=>'!', '%2A'=>'*', '%27'=>"'", '%28'=>'(', '%29'=>')');
        return strtr(rawurlencode($str), $revert);
    }

    public static function buildUri($uuid, $server, array $options = [])
    {
        $server = ServerNormalizer::normalize($server);
        if (ServerNormalizer::isXmc($server) && !($options['include_finalmask'] ?? true)) {
            return '';
        }
        $method = "build" . ucfirst($server['type']) . "Uri";

        if (method_exists(self::class, $method)) {
            if ($method === 'buildVlessUri') {
                return self::buildVlessUri($uuid, $server, $options);
            }
            return self::$method($uuid, $server);
        }

        return '';
    }

    public static function buildUriString($scheme, $auth, $server, $name, $params = [])
    {
        $host = self::formatHost($server['host']);
        $port = ServerNormalizer::firstPort($server);
        $query = http_build_query($params, '', '&', PHP_QUERY_RFC3986);

        return "{$scheme}://{$auth}@{$host}:{$port}?{$query}#{$name}\r\n";
    }

    public static function formatHost($host)
    {
        return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? "[$host]" : $host;
    }

    public static function buildShadowsocksUri($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $cipher = $server['cipher'];
        $password = ServerNormalizer::ss2022Password((string)$uuid, $server);
        $name = rawurlencode($server['name']);
        $str = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode("{$cipher}:{$password}"));
        $add = self::formatHost($server['host']);
        $port = ServerNormalizer::firstPort($server);
        $uri = "ss://{$str}@{$add}:{$port}";
        $httpObfs = ServerNormalizer::ssHttpObfs($server);
        if ($httpObfs !== null) {
            $obfsHost = rawurlencode($httpObfs['host']);
            $obfsPath = rawurlencode($httpObfs['path']);
            $uri .= "?plugin=obfs-local;obfs=http;obfs-host={$obfsHost};path={$obfsPath}";
        }
        return $uri . "#{$name}\r\n";
    }

    public static function buildVmessUri($uuid, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $tlsMode = ServerNormalizer::tlsMode($server);
        $config = [
            "v" => "2",
            "ps" => $server['name'],
            "add" => (string)$server['host'],
            "port" => (string)ServerNormalizer::firstPort($server),
            "id" => $uuid,
            "aid" => '0',
            "scy" => 'auto',
            "net" => $server['network'] ?? 'tcp',
            "type" => 'none',
            "host" => '',
            "path" => '',
            "tls" => $tlsMode > 0 ? "tls" : "",
        ];

        if ($tlsMode > 0) {
            $config['fp'] = ServerNormalizer::fingerprint($server, 'chrome');
            $config['allowInsecure'] = ServerNormalizer::allowInsecure($server) ? 1 : 0;
            $config['sni'] = ServerNormalizer::serverName($server);
            $echMode = ServerNormalizer::echMode($server);
            if ($echMode === 'cloudflare') {
                $config['ech'] = 'cloudflare-ech.com+https://doh.pub/dns-query';
            } elseif ($echMode === 'custom') {
                $config['ech'] = ServerNormalizer::echConfigBase64($server);
            }
        }

        $network = (string)($server['network'] ?? 'tcp');
        $networkSettings = $server['network_settings'];

        switch ($network) {
            case 'tcp':
                if (!empty($networkSettings['header']['type']) && $networkSettings['header']['type'] === 'http') {
                    $config['type'] = $networkSettings['header']['type'];
                    $config['host'] = $networkSettings['header']['request']['headers']['Host'][0] ?? '';
                    $config['path'] = $networkSettings['header']['request']['path'][0] ?? '';
                }
                break;

            case 'ws':
                $config['path'] = $networkSettings['path'] ?? '';
                $config['host'] = $networkSettings['headers']['Host'] ?? '';
                if (!empty($networkSettings['security'])) {
                    $config['scy'] = $networkSettings['security'];
                }
                break;

            case 'grpc':
                $config['path'] = $networkSettings['serviceName'] ?? '';
                break;

            case 'kcp':
                if (isset($networkSettings['seed'])) {
                    $config['path'] = $networkSettings['seed'];
                }
                $config['type'] = $networkSettings['header']['type'] ?? 'none';
                break;

            case 'httpupgrade':
                $config['path'] = $networkSettings['path'] ?? '';
                $config['host'] = $networkSettings['host'] ?? ($networkSettings['headers']['Host'] ?? '');
                break;

            case 'xhttp':
                $config['path'] = $networkSettings['path'] ?? '';
                $config['host'] = $networkSettings['host'] ?? '';
                $config['mode'] = $networkSettings['mode'] ?? 'auto';
                if (isset($networkSettings['extra'])) {
                    $config['extra'] = json_encode($networkSettings['extra'], JSON_UNESCAPED_SLASHES);
                }
                break;
        }

        $config = array_filter($config, static function ($v) {
            return $v !== null;
        });

        return "vmess://" . base64_encode(json_encode($config, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) . "\r\n";
    }

    public static function buildVlessUri($uuid, $server, array $options = [])
    {
        $server = ServerNormalizer::normalize($server);
        $name = self::encodeURIComponent($server['name']);
        $tlsMode = ServerNormalizer::tlsMode($server);
        $network = (string)($server['network'] ?? 'tcp');

        $config = [
            'type' => $network,
            'encryption' => ServerNormalizer::vlessEncryptionString($server) ?? 'none',
            'security' => $tlsMode === 2 ? 'reality' : ($tlsMode === 1 ? 'tls' : 'none'),
        ];

        if (!empty($server['flow'])) {
            $config['flow'] = $server['flow'];
        }

        if ($tlsMode > 0) {
            $config['fp'] = ServerNormalizer::fingerprint($server, 'chrome');
            $sni = ServerNormalizer::serverName($server);
            if ($sni !== '') {
                $config['sni'] = $sni;
            }
            $alpn = ServerNormalizer::alpn($server);
            if (!empty($alpn)) {
                $config['alpn'] = implode(',', $alpn);
            }
            if ($tlsMode === 2) {
                $pbk = ServerNormalizer::publicKey($server);
                $sid = ServerNormalizer::shortId($server);
                $spx = ServerNormalizer::spiderX($server);
                $pqv = ServerNormalizer::mldsa65Verify($server);
                if ($pbk !== '') $config['pbk'] = $pbk;
                if ($sid !== '') $config['sid'] = $sid;
                if ($spx !== '') $config['spx'] = $spx;
                if ($pqv !== '') $config['pqv'] = $pqv;
            } else {
                $allowInsecure = ServerNormalizer::allowInsecure($server) ? 1 : 0;
                $config['insecure'] = $allowInsecure;
                $config['allowInsecure'] = $allowInsecure;
            }
        }

        $echMode = ServerNormalizer::echMode($server);
        if ($echMode === 'cloudflare') {
            $config['ech'] = 'cloudflare-ech.com+https://doh.pub/dns-query';
        } elseif ($echMode === 'custom') {
            $echB64 = ServerNormalizer::echConfigBase64($server);
            if ($echB64 !== null) {
                $config['ech'] = $echB64;
            }
        }

        if (($options['include_finalmask'] ?? true) && ServerNormalizer::isXmc($server)) {
            $fmSettings = is_array($server['finalmask_tcp_settings'] ?? null) ? $server['finalmask_tcp_settings'] : [];
            if (!empty($fmSettings['password'])) {
                $xmcSettings = ['password' => (string)$fmSettings['password']];
                if (!empty($fmSettings['hostname'])) {
                    $xmcSettings['hostname'] = (string)$fmSettings['hostname'];
                }
                if (!empty($fmSettings['usernames'])) {
                    $xmcSettings['usernames'] = (array)$fmSettings['usernames'];
                }
                $config['fm'] = json_encode([
                    'tcp' => [
                        [
                            'type' => 'xmc',
                            'settings' => $xmcSettings,
                        ],
                    ],
                ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            }
        }

        self::configureNetworkSettings($server, $config);

        $config = array_filter($config, static function ($v) {
            return $v !== null && $v !== '';
        });

        return self::buildUriString('vless', $uuid, $server, $name, $config);
    }

    public static function buildTrojanUri($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $allowInsecure = ServerNormalizer::allowInsecure($server) ? 1 : 0;
        $sni = ServerNormalizer::serverName($server);
        $network = (string)($server['network'] ?? 'tcp');

        $config = [
            'allowInsecure' => $allowInsecure,
            'insecure' => $allowInsecure,
            'security' => ServerNormalizer::isReality($server) ? 'reality' : 'tls',
            'type' => $network,
        ];
        if ($sni !== '') {
            $config['peer'] = $sni;
            $config['sni'] = $sni;
        }
        $fp = ServerNormalizer::fingerprint($server, '');
        if ($fp !== '') {
            $config['fp'] = $fp;
        }
        if (ServerNormalizer::isReality($server)) {
            unset($config['allowInsecure'], $config['insecure']);
            $pbk = ServerNormalizer::publicKey($server);
            $sid = ServerNormalizer::shortId($server);
            if ($pbk !== '') $config['pbk'] = $pbk;
            if ($sid !== '') $config['sid'] = $sid;
        }

        if (in_array($network, ['grpc', 'ws', 'httpupgrade', 'xhttp', 'tcp'], true)) {
            self::configureNetworkSettings($server, $config);
        }

        $echMode = ServerNormalizer::echMode($server);
        if ($echMode === 'cloudflare') {
            $config['ech'] = 'cloudflare-ech.com+https://doh.pub/dns-query';
        } elseif ($echMode === 'custom') {
            $echB64 = ServerNormalizer::echConfigBase64($server);
            if ($echB64 !== null) {
                $config['ech'] = $echB64;
            }
        }

        $config = array_filter($config, static function ($v) {
            return $v !== null && $v !== '';
        });

        $query = http_build_query($config, '', '&', PHP_QUERY_RFC3986);
        $port = ServerNormalizer::firstPort($server);
        return "trojan://" . rawurlencode($password) . "@" . self::formatHost($server['host']) . ":{$port}?{$query}#" . rawurlencode($server['name']) . "\r\n";
    }

    public static function buildHysteriaUri($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $isV2 = (int)($server['version'] ?? 1) === 2;
        if ($isV2) {
            return self::buildHysteria2Uri($password, $server);
        }

        $remote = self::formatHost($server['host']);
        $name = self::encodeURIComponent($server['name']);
        $firstPort = ServerNormalizer::firstPort($server);
        $insecure = ServerNormalizer::allowInsecure($server) ? 1 : 0;
        $sni = ServerNormalizer::serverName($server);

        $params = [
            'protocol' => 'udp',
            'auth' => $password,
            'insecure' => $insecure,
            'peer' => $sni,
            'upmbps' => $server['up_mbps'] ?? 0,
            'downmbps' => $server['down_mbps'] ?? 0,
        ];
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $params['obfs'] = $server['obfs'];
            $params['obfsParam'] = $server['obfs_password'];
        }
        $mport = ServerNormalizer::portHoppingRange($server);
        if ($mport !== null) {
            $params['mport'] = $mport;
        }
        $query = http_build_query($params, '', '&', PHP_QUERY_RFC3986);
        return "hysteria://{$remote}:{$firstPort}/?{$query}#{$name}\r\n";
    }

    public static function buildHysteria2Uri($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $remote = self::formatHost($server['host']);
        $name = self::encodeURIComponent($server['name']);
        $firstPort = ServerNormalizer::firstPort($server);
        $insecure = ServerNormalizer::allowInsecure($server) ? 1 : 0;
        $sni = ServerNormalizer::serverName($server);
        $encodedPassword = rawurlencode($password);

        $params = [
            'insecure' => $insecure,
        ];
        if ($sni !== '') {
            $params['sni'] = $sni;
        }
        if (!empty($server['obfs']) && !empty($server['obfs_password'])) {
            $params['obfs'] = $server['obfs'];
            $params['obfs-password'] = $server['obfs_password'];
        }
        $mport = ServerNormalizer::portHoppingRange($server);
        if ($mport !== null) {
            $params['mport'] = $mport;
            $params['hop_interval'] = ServerNormalizer::hopIntervalSeconds($server, 30);
        }
        // Client-perspective bandwidth: server down_mbps -> client upmbps, server up_mbps -> client downmbps.
        $upMbps = (int)($server['down_mbps'] ?? 0);
        if ($upMbps > 0) {
            $params['upmbps'] = $upMbps;
        }
        $downMbps = (int)($server['up_mbps'] ?? 0);
        if ($downMbps > 0) {
            $params['downmbps'] = $downMbps;
        }
        $echMode = ServerNormalizer::echMode($server);
        if ($echMode === 'cloudflare') {
            $params['ech'] = 'cloudflare-ech.com+https://doh.pub/dns-query';
        } elseif ($echMode === 'custom') {
            $echB64 = ServerNormalizer::echConfigBase64($server);
            if ($echB64 !== null) {
                $params['ech'] = $echB64;
            }
        }
        $query = http_build_query($params, '', '&', PHP_QUERY_RFC3986);
        return "hysteria2://{$encodedPassword}@{$remote}:{$firstPort}/?{$query}#{$name}\r\n";
    }

    public static function buildTuicUri($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $alpn = ServerNormalizer::alpn($server, ['h3']);
        $config = [
            'sni' => ServerNormalizer::serverName($server),
            'alpn' => implode(',', $alpn),
            'congestion_control' => !empty($server['congestion_control']) ? $server['congestion_control'] : 'bbr',
            'allow_insecure' => ServerNormalizer::allowInsecure($server) ? 1 : 0,
            'disable_sni' => !empty($server['disable_sni']) ? 1 : 0,
            'udp_relay_mode' => !empty($server['udp_relay_mode']) ? $server['udp_relay_mode'] : 'native',
        ];
        if (!empty($server['zero_rtt_handshake'])) {
            $config['reduce_rtt'] = 1;
        }

        $remote = self::formatHost($server['host']);
        $port = ServerNormalizer::firstPort($server);
        $name = self::encodeURIComponent($server['name']);

        $query = http_build_query($config, '', '&', PHP_QUERY_RFC3986);
        $encodedPassword = rawurlencode($password);
        return "tuic://{$encodedPassword}:{$encodedPassword}@{$remote}:{$port}?{$query}#{$name}\r\n";
    }

    public static function buildAnytlsUri($password, $server)
    {
        $server = ServerNormalizer::normalize($server);
        $alpn = ServerNormalizer::alpn($server, ['h2', 'http/1.1']);
        $config = [
            'insecure' => ServerNormalizer::allowInsecure($server) ? 1 : 0,
            'fp' => ServerNormalizer::fingerprint($server, 'chrome'),
            'alpn' => implode(',', $alpn),
        ];
        $sni = ServerNormalizer::serverName($server);
        if ($sni !== '') {
            $config['sni'] = $sni;
        }
        $echMode = ServerNormalizer::echMode($server);
        if ($echMode === 'cloudflare') {
            $config['ech'] = 'cloudflare-ech.com+https://doh.pub/dns-query';
        } elseif ($echMode === 'custom') {
            $echB64 = ServerNormalizer::echConfigBase64($server);
            if ($echB64 !== null) {
                $config['ech'] = $echB64;
            }
        }
        $remote = self::formatHost($server['host']);
        $port = ServerNormalizer::firstPort($server);
        $name = self::encodeURIComponent($server['name']);
        $query = http_build_query($config, '', '&', PHP_QUERY_RFC3986);
        return "anytls://" . rawurlencode($password) . "@{$remote}:{$port}/?{$query}#{$name}\r\n";
    }

    /**
     * Generate ECH (Encrypted Client Hello) key pair aligned with Xray-core & RFC 9460.
     * - ech_key: Xray ECHServerKeys (ConvertToGoECHKeys):
     *     uint16_be(len(privKey)) || privKey(32B) || uint16_be(len(echConfig)) || echConfig
     * - ech_config: RFC ECHConfigList:
     *     uint16_be(len(echConfig)) || echConfig
     *
     * @param string $outerSni The cover/front domain for the outer ClientHello SNI (public_name).
     */
    public static function generateEchKeyPair($outerSni)
    {
        $privateKey = random_bytes(32);
        $publicKey = SodiumCompat::crypto_scalarmult_base($privateKey);

        $configId = random_int(0, 255);

        // ECHConfig contents per RFC 9460 / draft-ietf-tls-esni
        $configData = pack('C', $configId);                      // config_id
        $configData .= pack('n', 0x0020);                        // kem_id: DHKEM(X25519, HKDF-SHA256)
        $configData .= pack('n', 32) . $publicKey;               // public_key with length prefix
        // cipher suites: {HKDF-SHA256, AES-128-GCM}, {HKDF-SHA256, AES-256-GCM}, {HKDF-SHA256, ChaCha20-Poly1305}
        $suites = pack('nnnnnn', 0x0001, 0x0001, 0x0001, 0x0002, 0x0001, 0x0003);
        $configData .= pack('n', strlen($suites)) . $suites;
        $configData .= pack('C', 0);                             // maximum_name_length
        $configData .= pack('C', strlen($outerSni)) . $outerSni; // public_name (cover domain)
        $configData .= pack('n', 0);                             // extensions (empty)

        // Single RFC ECHConfig = version(0xfe0d) + length + contents
        $echConfig = pack('n', 0xfe0d) . pack('n', strlen($configData)) . $configData;

        // Client ECHConfigList requires outer 2-byte big-endian length prefix per RFC 9460 & Go crypto/tls
        $echConfigList = pack('n', strlen($echConfig)) . $echConfig;

        // Server ECHServerKeys per Xray-core ConvertToGoECHKeys:
        // uint16_be(len(privKey)) || privKey || uint16_be(len(echConfig)) || echConfig
        $echKeys = pack('n', strlen($privateKey)) . $privateKey
            . pack('n', strlen($echConfig)) . $echConfig;

        return [
            'ech_key' => base64_encode($echKeys),
            'ech_config' => base64_encode($echConfigList),
        ];
    }

    public static function configureNetworkSettings($server, &$config)
    {
        $network = $server['network'];
        $settings = $server['network_settings'] ?? ($server['networkSettings'] ?? []);

        switch ($network) {
            case 'tcp':
                self::configureTcpSettings($settings, $config);
                break;
            case 'ws':
                self::configureWsSettings($settings, $config);
                break;
            case 'grpc':
                self::configureGrpcSettings($settings, $config);
                break;
            case 'kcp':
                self::configureKcpSettings($settings, $config);
                break;
            case 'httpupgrade':
                self::configureHttpupgradeSettings($settings, $config);
                break;
            case 'xhttp':
                self::configureXhttpSettings($settings, $config);
                break;
        }
    }

    public static function configureTcpSettings($settings, &$config)
    {
        $header = $settings['header'] ?? [];
        if (isset($header['type']) && $header['type'] === 'http') {
            $config['headerType'] = 'http';
            $config['host'] = $header['request']['headers']['Host'][0] ?? '';
            $config['path'] = $header['request']['path'][0] ?? '';
        }
    }

    public static function configureWsSettings($settings, &$config)
    {
        $config['path'] = $settings['path'] ?? '';
        $config['host'] = $settings['headers']['Host'] ?? '';
    }

    public static function configureGrpcSettings($settings, &$config)
    {
        $config['serviceName'] = $settings['serviceName'] ?? '';
    }

    public static function configureKcpSettings($settings, &$config)
    {
        $config['headerType'] = $settings['header']['type'] ?? 'none';
        if (isset($settings['seed'])) {
            $config['seed'] = $settings['seed'];
        }
    }

    public static function configureHttpupgradeSettings($settings, &$config)
    {
        $config['path'] = $settings['path'] ?? '';
        $config['host'] = $settings['host'] ?? '';
    }

    public static function configureXhttpSettings($settings, &$config)
    {
        $config['path'] = $settings['path'] ?? '';
        $config['host'] = $settings['host'] ?? '';
        $config['mode'] = $settings['mode'] ?? 'auto';
        $config['extra'] = isset($settings['extra']) ? json_encode($settings['extra'], JSON_UNESCAPED_SLASHES) : null;
    }
}
