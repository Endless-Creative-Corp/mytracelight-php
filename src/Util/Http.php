<?php

declare(strict_types=1);

namespace MyTraceLight\Util;

use MyTraceLight\Client;
use MyTraceLight\Dsn;

/**
 * @internal
 */
final class Http
{
    public static function getMyTraceLightAuthHeader(Dsn $dsn, string $sdkIdentifier, string $sdkVersion): string
    {
        $authHeader = [
            'mytracelight_version=' . Client::PROTOCOL_VERSION,
            'mytracelight_client=' . $sdkIdentifier . '/' . $sdkVersion,
            'mytracelight_key=' . $dsn->getPublicKey(),
        ];

        return 'MyTraceLight ' . implode(', ', $authHeader);
    }

    /**
     * @return string[]
     */
    public static function getRequestHeaders(Dsn $dsn, string $sdkIdentifier, string $sdkVersion): array
    {
        return [
            'Content-Type: application/x-mytracelight-envelope',
            'X-MyTraceLight-Auth: ' . self::getMyTraceLightAuthHeader($dsn, $sdkIdentifier, $sdkVersion),
        ];
    }

    /**
     * @param string[][] $headers
     *
     * @param-out string[][] $headers
     */
    public static function parseResponseHeaders(string $headerLine, array &$headers): int
    {
        if (strpos($headerLine, ':') === false) {
            return \strlen($headerLine);
        }

        [$name, $value] = explode(':', trim($headerLine), 2);

        $name = trim($name);
        $value = trim($value);

        if (isset($headers[$name])) {
            $headers[$name][] = $value;
        } else {
            $headers[$name] = (array) $value;
        }

        return \strlen($headerLine);
    }
}
