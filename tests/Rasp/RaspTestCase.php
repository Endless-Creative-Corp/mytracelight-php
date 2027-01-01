<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Rasp;

use MyTraceLight\ClientBuilder;
use MyTraceLight\Event;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Rasp\Agent;
use MyTraceLight\Rasp\Config;
use MyTraceLight\Rasp\Detection;
use MyTraceLight\State\Hub;
use MyTraceLight\State\Scope;
use PHPUnit\Framework\TestCase;

abstract class RaspTestCase extends TestCase
{
    /**
     * @var string
     */
    protected $cacheDir;

    /**
     * @var Event[]
     */
    protected $events = [];

    protected function setUp(): void
    {
        $this->cacheDir = sys_get_temp_dir() . '/mytracelight-rasp-test-' . bin2hex(random_bytes(6));
        $this->events = [];

        $client = ClientBuilder::create([
            'dsn' => 'http://public@example.com/1',
            'default_integrations' => false,
            'traces_sample_rate' => 1.0,
            'before_send' => function (Event $event): ?Event {
                $this->events[] = $event;

                return null;
            },
            'before_send_transaction' => function (Event $event): ?Event {
                $this->events[] = $event;

                return null;
            },
        ])->getClient();

        MyTraceLightSdk::setCurrentHub(new Hub($client, new Scope()));
    }

    protected function tearDown(): void
    {
        self::removeDirectory($this->cacheDir);
    }

    /**
     * @param array<string, mixed> $options
     */
    protected function createAgent(array $options = []): Agent
    {
        return new Agent(new Config($options + ['cache_dir' => $this->cacheDir]));
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed>  $form
     */
    protected function inspect(Agent $agent, string $method, string $target, string $contentType = '', string $body = '', array $headers = [], array $form = []): ?Detection
    {
        return $agent->inspectParts([
            'REQUEST_METHOD' => $method,
            'REQUEST_URI' => $target,
            'CONTENT_TYPE' => $contentType,
            'REMOTE_ADDR' => '198.51.100.7',
        ], $headers, null, static function () use ($body): string {
            return $body;
        }, $form);
    }

    private static function removeDirectory(string $directory): void
    {
        foreach (glob($directory . '/*') ?: [] as $path) {
            is_dir($path) ? self::removeDirectory($path) : unlink($path);
        }

        if (is_dir($directory)) {
            rmdir($directory);
        }
    }
}
