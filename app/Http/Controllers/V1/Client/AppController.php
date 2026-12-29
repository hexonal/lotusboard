<?php

namespace App\Http\Controllers\V1\Client;

use App\Http\Controllers\Controller;
use App\Protocols\ClashMeta;
use App\Protocols\Support\ServerNormalizer;
use App\Services\ServerService;
use App\Services\UserService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Symfony\Component\Yaml\Yaml;

class AppController extends Controller
{
    public function getConfig(Request $request)
    {
        $servers = [];
        $user = $request->user;
        $userService = new UserService();
        if ($userService->isAvailable($user) && $userService->hasUnusedTraffic($user)) {
            $serverService = app(ServerService::class);
            $servers = $serverService->getAvailableServers($user);
        }
        $defaultConfig = base_path() . '/resources/rules/app.clash.yaml';
        $customConfig = base_path() . '/resources/rules/custom.app.clash.yaml';
        if (File::exists($customConfig)) {
            $config = Yaml::parseFile($customConfig);
        } else {
            $config = Yaml::parseFile($defaultConfig);
        }
        if (!is_array($config)) {
            $config = ['proxies' => [], 'proxy-groups' => []];
        }

        $proxy = [];
        $proxies = [];
        foreach ($servers as $item) {
            $built = ClashMeta::buildProxy($user['uuid'], $item);
            if ($built !== null) {
                $proxy[] = $built;
                $proxies[] = $built['name'];
            }
        }

        $appName = (string)config('v2board.app_name', 'V2Board');
        $config['proxies'] = array_merge(is_array($config['proxies'] ?? null) ? $config['proxies'] : [], $proxy);

        // Expand $app_name inside PHP structures before pruning & dumping so YAML special
        // characters (e.g. colons or quotes in app_name) are properly escaped and pruning
        // matches final group names consistently.
        if (isset($config['proxy-groups']) && is_array($config['proxy-groups'])) {
            foreach ($config['proxy-groups'] as $k => $v) {
                if (isset($v['name']) && is_string($v['name'])) {
                    $config['proxy-groups'][$k]['name'] = str_replace('$app_name', $appName, $v['name']);
                }
                if (isset($v['proxies']) && is_array($v['proxies'])) {
                    $config['proxy-groups'][$k]['proxies'] = array_map(
                        static function ($member) use ($appName) {
                            return is_string($member) ? str_replace('$app_name', $appName, $member) : $member;
                        },
                        $v['proxies']
                    );
                }
            }
        }
        if (isset($config['rules']) && is_array($config['rules'])) {
            $config['rules'] = array_map(
                static function ($rule) use ($appName) {
                    return is_string($rule) ? str_replace('$app_name', $appName, $rule) : $rule;
                },
                $config['rules']
            );
        }

        ServerNormalizer::populateAndPruneClashGroups($config, $proxies);

        $yamlContent = Yaml::dump($config, 2, 4, Yaml::DUMP_EMPTY_ARRAY_AS_SEQUENCE);
        return response($yamlContent, 200)
            ->header('Content-Type', 'text/yaml');
    }

    public function getVersion(Request $request)
    {
        $ua = (string)$request->header('user-agent', '');
        if (strpos($ua, 'tidalab/4.0.0') !== false
            || strpos($ua, 'tunnelab/4.0.0') !== false
        ) {
            if (strpos($ua, 'Win64') !== false) {
                return response([
                    'data' => [
                        'version' => config('v2board.windows_version'),
                        'download_url' => config('v2board.windows_download_url')
                    ]
                ]);
            } else {
                return response([
                    'data' => [
                        'version' => config('v2board.macos_version'),
                        'download_url' => config('v2board.macos_download_url')
                    ]
                ]);
            }
            return;
        }
        return response([
            'data' => [
                'windows_version' => config('v2board.windows_version'),
                'windows_download_url' => config('v2board.windows_download_url'),
                'macos_version' => config('v2board.macos_version'),
                'macos_download_url' => config('v2board.macos_download_url'),
                'android_version' => config('v2board.android_version'),
                'android_download_url' => config('v2board.android_download_url')
            ]
        ]);
    }
}
