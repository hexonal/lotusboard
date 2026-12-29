<?php
namespace App\Logging;

use Illuminate\Support\Facades\Log;
use Monolog\Handler\AbstractProcessingHandler;
use Monolog\Logger;
use App\Models\Log as LogModel;

class MysqlLoggerHandler extends AbstractProcessingHandler
{
    private const REDACTED = '[REDACTED]';

    /**
     * Sensitive parameter/field patterns that must never be persisted in plaintext
     * inside `v2_log.data`, `v2_log.uri`, or `v2_log.context`.
     */
    private const SENSITIVE_KEY_PATTERN = '/password|token|auth_data|authorization|server_token|private_key|smtp_password|telegram_bot_token|ech_key|mldsa65_?seed|secret|apikey|(^|[_-])key$/i';

    public function __construct($level = Logger::DEBUG, bool $bubble = true)
    {
        parent::__construct($level, $bubble);
    }

    public static function isSensitiveKey(string $key): bool
    {
        return preg_match(self::SENSITIVE_KEY_PATTERN, $key) === 1;
    }

    /**
     * Recursively redact sensitive keys from request payloads or log context arrays.
     *
     * @param mixed $data
     * @return mixed
     */
    public static function sanitizeData($data)
    {
        if (!is_array($data)) {
            return $data;
        }
        $sanitized = [];
        foreach ($data as $k => $v) {
            if (is_string($k) && self::isSensitiveKey($k)) {
                $sanitized[$k] = self::REDACTED;
                continue;
            }
            if (is_array($v)) {
                $sanitized[$k] = self::sanitizeData($v);
            } elseif (is_object($v)) {
                $sanitized[$k] = self::sanitizeData((array)$v);
            } else {
                $sanitized[$k] = $v;
            }
        }
        return $sanitized;
    }

    /**
     * Mask sensitive query-string parameters in a request URI while preserving
     * path and non-sensitive query keys for diagnostics.
     */
    public static function sanitizeUri(?string $uri): string
    {
        if ($uri === null || $uri === '') {
            return '';
        }
        $qPos = strpos($uri, '?');
        if ($qPos === false) {
            return $uri;
        }
        $path = substr($uri, 0, $qPos);
        $rest = substr($uri, $qPos + 1);
        $hashPos = strpos($rest, '#');
        $queryStr = $hashPos === false ? $rest : substr($rest, 0, $hashPos);
        $fragment = $hashPos === false ? '' : substr($rest, $hashPos);
        if ($queryStr === '') {
            return $uri;
        }

        $parts = explode('&', $queryStr);
        $maskedParts = [];
        foreach ($parts as $part) {
            if ($part === '') {
                $maskedParts[] = $part;
                continue;
            }
            $eqPos = strpos($part, '=');
            if ($eqPos === false) {
                $decodedKey = urldecode($part);
                $maskedParts[] = self::isSensitiveKey($decodedKey) ? ($part . '=' . self::REDACTED) : $part;
                continue;
            }
            $rawKey = substr($part, 0, $eqPos);
            $decodedKey = urldecode($rawKey);
            if (self::isSensitiveKey($decodedKey)) {
                $maskedParts[] = $rawKey . '=' . self::REDACTED;
            } else {
                $maskedParts[] = $part;
            }
        }

        return $path . '?' . implode('&', $maskedParts) . $fragment;
    }

    protected function write(array $record): void
    {
        try {
            if (isset($record['context']['exception']) && is_object($record['context']['exception'])) {
                $record['context']['exception'] = (array)$record['context']['exception'];
            }
            $requestData = self::sanitizeData(request()->all() ?? []);
            $rawUri = $record['request_uri'] ?? request()->getRequestUri();
            $sanitizedContext = isset($record['context']) ? self::sanitizeData($record['context']) : null;
            $log = [
                'title' => $record['message'],
                'level' => $record['level_name'],
                'host' => $record['request_host'] ?? request()->getSchemeAndHttpHost(),
                'uri' => self::sanitizeUri(is_string($rawUri) ? $rawUri : ''),
                'method' => $record['request_method'] ?? request()->getMethod(),
                'ip' => request()->getClientIp(),
                'data' => json_encode($requestData, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'context' => $sanitizedContext !== null ? json_encode($sanitizedContext, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) : '',
                'created_at' => strtotime($record['datetime']),
                'updated_at' => strtotime($record['datetime']),
            ];

            LogModel::insert($log);
        } catch (\Exception $e) {
            Log::channel('daily')->error($e->getMessage() . $e->getFile() . $e->getTraceAsString());
        }
    }
}
