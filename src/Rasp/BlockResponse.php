<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * What a blocked client receives.
 */
final class BlockResponse
{
    public const REQUEST_ID_HEADER = 'X-MyTraceLight-Request-Id';

    private function __construct()
    {
    }

    /**
     * @return array<string, string>
     */
    public static function getHeaders(Detection $detection): array
    {
        return [
            'Content-Type' => 'application/json',
            self::REQUEST_ID_HEADER => $detection->eventId,
        ];
    }

    public static function getBody(Detection $detection): string
    {
        return '{"error":"request blocked by application security policy","request_id":"' . $detection->eventId . '"}';
    }

    /**
     * Sends the response with the functions of PHP.
     */
    public static function send(Detection $detection, int $status): void
    {
        if (!headers_sent()) {
            http_response_code($status);

            foreach (self::getHeaders($detection) as $name => $value) {
                header($name . ': ' . $value);
            }
        }

        echo self::getBody($detection);
    }
}
