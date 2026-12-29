<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Util;

use PHPUnit\Framework\TestCase;
use MyTraceLight\Dsn;
use MyTraceLight\Util\Http;

final class HttpTest extends TestCase
{
    public function testGetMyTraceLightAuthHeader(): void
    {
        $dsn = Dsn::createFromString('http://public@example.com/1');

        $this->assertSame(
            'MyTraceLight mytracelight_version=7, mytracelight_client=mytracelight.sdk.identifier/1.2.3, mytracelight_key=public',
            Http::getMyTraceLightAuthHeader($dsn, 'mytracelight.sdk.identifier', '1.2.3')
        );
    }

    /**
     * @dataProvider getRequestHeadersDataProvider
     */
    public function testGetRequestHeaders(Dsn $dsn, string $sdkIdentifier, string $sdkVersion, array $expectedResult): void
    {
        $this->assertSame($expectedResult, Http::getRequestHeaders($dsn, $sdkIdentifier, $sdkVersion));
    }

    public static function getRequestHeadersDataProvider(): \Generator
    {
        yield [
            Dsn::createFromString('http://public@example.com/1'),
            'mytracelight.sdk.identifier',
            '1.2.3',
            [
                'Content-Type: application/x-mytracelight-envelope',
                'X-MyTraceLight-Auth: ' . Http::getMyTraceLightAuthHeader(
                    Dsn::createFromString('http://public@example.com/1'),
                    'mytracelight.sdk.identifier',
                    '1.2.3'
                ),
            ],
        ];
    }

    /**
     * @dataProvider parseResponseHeadersDataProvider
     */
    public function testParseResponseHeaders(string $headerline, $expectedResult): void
    {
        $responseHeaders = [];

        Http::parseResponseHeaders($headerline, $responseHeaders);

        $this->assertSame($expectedResult, $responseHeaders);
    }

    public static function parseResponseHeadersDataProvider(): \Generator
    {
        yield [
            'Content-Type: application/json',
            [
                'Content-Type' => [
                    'application/json',
                ],
            ],
        ];

        yield [
            'X-MyTraceLight-Rate-Limits: 60:transaction:key,2700:default;error;security:organization',
            [
                'X-MyTraceLight-Rate-Limits' => [
                    '60:transaction:key,2700:default;error;security:organization',
                ],
            ],
        ];

        yield [
            'Invalid',
            [],
        ];
    }
}
