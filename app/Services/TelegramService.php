<?php
namespace App\Services;

use App\Jobs\SendTelegramJob;
use App\Models\User;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Exception\GuzzleException;

class TelegramService {
    protected $api;
    protected $http;

    public function __construct($token = '', ?HttpClient $http = null)
    {
        $resolvedToken = trim((string)($token ?: config('v2board.telegram_bot_token', '')));
        $this->api = 'https://api.telegram.org/bot' . $resolvedToken . '/';
        $this->http = $http ?? new HttpClient([
            'timeout' => 10,
            'connect_timeout' => 5,
            'http_errors' => false,
        ]);
    }

    public function sendMessage(int $chatId, string $text, string $parseMode = '')
    {
        if ($parseMode === 'markdown') {
            $text = str_replace('_', '\_', $text);
        }
        $params = [
            'chat_id' => $chatId,
            'text' => $text,
        ];
        if ($parseMode !== '') {
            $params['parse_mode'] = $parseMode;
        }
        $this->request('sendMessage', $params);
    }

    public function approveChatJoinRequest(int $chatId, int $userId)
    {
        $this->request('approveChatJoinRequest', [
            'chat_id' => $chatId,
            'user_id' => $userId
        ]);
    }

    public function declineChatJoinRequest(int $chatId, int $userId)
    {
        $this->request('declineChatJoinRequest', [
            'chat_id' => $chatId,
            'user_id' => $userId
        ]);
    }

    public function getMe()
    {
        return $this->request('getMe');
    }

    public function setWebhook(string $url, ?string $secretToken = null)
    {
        $commands = $this->discoverCommands(base_path('app/Plugins/Telegram/Commands'));
        $this->setMyCommands($commands);
        $params = [
            'url' => $url
        ];
        if ($secretToken !== null && $secretToken !== '') {
            $params['secret_token'] = $secretToken;
        }
        return $this->request('setWebhook', $params);
    }

    public function discoverCommands(string $directory): array
    {
        $commands = [];

        foreach (glob($directory . '/*.php') ?: [] as $file) {
            $className = 'App\\Plugins\\Telegram\\Commands\\' . basename($file, '.php');

            if (!class_exists($className)) {
                require_once $file;
            }

            if (!class_exists($className)) {
                continue;
            }

            try {
                $ref = new \ReflectionClass($className);

                if (
                    $ref->hasProperty('command') &&
                    $ref->hasProperty('description')
                ) {
                    $commandProp = $ref->getProperty('command');
                    $descProp = $ref->getProperty('description');

                    $command = $commandProp->isStatic()
                        ? $commandProp->getValue()
                        : $ref->newInstanceWithoutConstructor()->command;

                    $description = $descProp->isStatic()
                        ? $descProp->getValue()
                        : $ref->newInstanceWithoutConstructor()->description;

                    $commands[] = [
                        'command' => $command,
                        'description' => $description,
                    ];
                }
            } catch (\ReflectionException $e) {
                continue;
            }
        }
        return $commands;
    }

    public function setMyCommands(array $commands)
    {
        $this->request('setMyCommands', [
            'commands' => $commands,
        ]);
    }

    private function request(string $method, array $params = [])
    {
        try {
            $res = $this->http->post($this->api . $method, [
                'json' => $params,
            ]);
            $response = json_decode((string)$res->getBody());
        } catch (GuzzleException $e) {
            abort(500, '请求失败: ' . $e->getMessage());
        }

        if (!is_object($response) || !isset($response->ok)) {
            abort(500, '请求失败');
        }
        if (!$response->ok) {
            abort(500, '来自TG的错误：' . ($response->description ?? 'unknown error'));
        }
        return $response;
    }

    public function sendMessageWithAdmin($message, $isStaff = false)
    {
        if (!config('v2board.telegram_bot_enable', 0)) return;
        $users = User::where(function ($query) use ($isStaff) {
            $query->where('is_admin', 1);
            if ($isStaff) {
                $query->orWhere('is_staff', 1);
            }
        })
            ->where('telegram_id', '!=', NULL)
            ->get();
        foreach ($users as $user) {
            SendTelegramJob::dispatch($user->telegram_id, $message);
        }
    }
}
