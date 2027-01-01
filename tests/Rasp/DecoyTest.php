<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Rasp;

use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\ServerRequest;
use MyTraceLight\ClientBuilder;
use MyTraceLight\Event;
use MyTraceLight\Integration\RequestFetcherInterface;
use MyTraceLight\Integration\RequestIntegration;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Rasp\BlockResponse;
use MyTraceLight\Rasp\Config;
use MyTraceLight\Rasp\Detection;
use MyTraceLight\Rasp\RaspMiddleware;
use MyTraceLight\Serializer\PayloadSerializer;
use MyTraceLight\State\Hub;
use Psr\Http\Message\ServerRequestInterface;

final class DecoyTest extends RaspTestCase
{
    private const VALUE = 'key_live_0123456789abcdef0123456789abcdef';

    private const DECOYS = ['paths' => ['/Internal/Backup/'], 'values' => [self::VALUE]];

    /**
     * @dataProvider pathProvider
     */
    public function testPath(string $target, bool $isDecoy): void
    {
        $detection = $this->inspect($this->createAgent(['mode' => 'block', 'decoys' => self::DECOYS]), 'GET', $target);

        if (!$isDecoy) {
            $this->assertNull($detection);

            return;
        }

        $this->assertNotNull($detection);
        $this->assertSame(['decoy.path', 'decoy', 'critical', 100, 'path'], [$detection->rule, $detection->category, $detection->severity, $detection->score, $detection->location]);
        $this->assertSame(explode('?', $target)[0], $detection->route);
    }

    public static function pathProvider(): array
    {
        return [
            ['/internal/backup', true],
            ['/INTERNAL/Backup//?a=1', true],
            ['/%69nternal/backup', true],
            ['/internal%2Fbackup%2f', true],
            ['/%2569nternal/backup', false],
            ['/internal/backup/x', false],
            ['/internal', false],
            ['/', false],
        ];
    }

    public function testRootPath(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'decoys' => ['paths' => ['/', '']]]);

        $this->assertNotNull($this->inspect($agent, 'GET', '/?x=1'));
        $this->assertNull($this->inspect($agent, 'GET', '/x'));
        $this->assertTrue((new Config(['decoys' => ['paths' => ['']]]))->getDecoys()->isEmpty());
    }

    /**
     * @dataProvider valueProvider
     *
     * @param array<string, string> $headers
     */
    public function testValue(string $location, string $param, string $target, array $headers = [], string $contentType = '', string $body = ''): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'decoys' => self::DECOYS]);
        $detection = $this->inspect($agent, 'POST', $target, $contentType, $body, $headers);

        $this->assertNotNull($detection);
        $this->assertSame(
            ['decoy.credential', 'decoy', 'critical', 100, $location, $param, '[decoy credential]'],
            [$detection->rule, $detection->category, $detection->severity, $detection->score, $detection->location, $detection->param, $detection->sample]
        );
        $this->assertCount(1, $this->events);
        $this->assertStringNotContainsString(self::VALUE, $this->serialize($this->events[0]));
        $this->assertStringNotContainsString(self::VALUE, BlockResponse::getBody($detection));
    }

    public static function valueProvider(): array
    {
        $v = self::VALUE;

        return [
            'bearer' => ['header', 'authorization', '/', ['Authorization' => "bearer  {$v} "]],
            'basic user' => ['header', 'authorization', '/', ['Authorization' => 'Basic ' . base64_encode("{$v}:x")]],
            'basic password' => ['header', 'authorization', '/', ['Authorization' => 'Basic ' . base64_encode("admin:{$v}")]],
            'api key' => ['header', 'x-api-key', '/', ['X-Api-Key' => $v]],
            'auth token' => ['header', 'x-auth-token', '/', ['X-Auth-Token' => $v]],
            'query' => ['query', 'key', "/?key=+{$v}+"],
            'cookie' => ['cookie', 'token', '/', ['Cookie' => "a=b; token={$v}"]],
            'form' => ['form', 'a[b]', '/', [], 'application/x-www-form-urlencoded', "a[b]={$v}"],
            'json' => ['json', 'auth.key', '/', [], 'application/json', "{\"auth\":{\"key\":\"{$v}\"}}"],
        ];
    }

    public function testOtherCredentialsAreNotDetected(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'decoys' => ['values' => [self::VALUE, 'too short', str_repeat('x', 257)]]]);

        $this->assertNull($this->inspect($agent, 'GET', '/?a=' . self::VALUE . 'x&b=too+short&c=' . str_repeat('x', 257), '', '', [
            'Authorization' => 'Bearer another_token_0123456789',
            'X-Csrf-Token' => self::VALUE,
        ]));
        $this->assertSame([], $this->events);
    }

    /**
     * @dataProvider modeProvider
     *
     * @param array<string, mixed> $options
     */
    public function testMode(array $options, ?string $mode): void
    {
        $detections = [];
        $agent = $this->createAgent($options + ['decoys' => self::DECOYS, 'on_detection' => static function (Detection $detection) use (&$detections): void {
            $detections[] = $detection->mode;
        }]);
        $blocking = $this->inspect($agent, 'GET', '/internal/backup');

        $this->assertSame($mode === null ? [] : [$mode], $detections);
        $this->assertSame($mode === 'block', $blocking !== null);
    }

    public static function modeProvider(): array
    {
        $off = array_fill_keys(['sqli', 'xss', 'path_traversal', 'cmd_injection', 'ssrf', 'jndi', 'template_injection', 'xxe', 'scanner'], 'off');

        return [
            [[], 'monitor'],
            [['mode' => 'block'], 'block'],
            [['mode' => 'off'], null],
            [['mode' => 'off', 'categories' => ['decoy' => 'block']], 'block'],
            [['mode' => 'block', 'categories' => ['decoy' => 'monitor']], 'monitor'],
            [['categories' => $off], 'monitor'],
            [['disabled_rules' => ['decoy.path']], null],
            [['mode' => 'block', 'allowlist' => [['ip' => '198.51.100.0/24']]], null],
        ];
    }

    public function testWithoutDecoysAllCategoriesOffMeansOff(): void
    {
        $categories = array_fill_keys(array_diff(\MyTraceLight\Rasp\Category::ALL, ['decoy']), 'off');

        $this->assertTrue((new Config(['categories' => $categories]))->isOff());
        $this->assertFalse((new Config(['categories' => $categories, 'decoys' => self::DECOYS]))->isOff());
    }

    public function testRemoteDecoysReplaceTheLocalOnes(): void
    {
        $local = new Config(['decoys' => self::DECOYS]);
        $this->assertTrue($local->withRemote(['mode' => 'block'])->getDecoys()->containsPath('/internal/backup'));

        $remote = $local->withRemote(['decoys' => [
            'paths' => [hash('sha256', '/old-admin'), 'nonsense', 5, null, str_repeat('g', 64)],
            'values' => 'nonsense',
        ]])->getDecoys();

        $this->assertTrue($remote->containsPath('/Old-Admin/'));
        $this->assertFalse($remote->containsPath('/internal/backup'));
        $this->assertFalse($remote->hasValues());

        $hashes = array_map(static function (int $i): string {
            return hash('sha256', '/p' . $i);
        }, range(0, 500));
        $remote = $local->withRemote(['decoys' => ['paths' => $hashes]])->getDecoys();

        $this->assertTrue($remote->containsPath('/p499'));
        $this->assertFalse($remote->containsPath('/p500'));
    }

    public function testReportsOnlyHaveTheDedupeWindow(): void
    {
        $agent = $this->createAgent(['report_burst' => 1, 'reports_per_minute' => 1, 'decoys' => self::DECOYS]);

        $this->inspect($agent, 'GET', '/a?x=%3Cscript%3E');
        $this->inspect($agent, 'GET', '/b?x=%3Cscript%3E');
        $this->assertCount(1, $this->events);

        $this->inspect($agent, 'GET', '/internal/backup');
        $this->inspect($agent, 'GET', '/internal/backup');
        $this->inspect($agent, 'GET', '/?k=' . self::VALUE);
        $this->assertCount(3, $this->events);
    }

    public function testRequestIntegrationDoesNotAddTheCredentialToTheEvents(): void
    {
        $request = new ServerRequest('POST', '/?key=' . self::VALUE . '&q=%3Cscript%3E', ['Content-Type' => 'application/json', 'X-Custom' => self::VALUE, 'Cookie' => 'a=' . self::VALUE], '{"note":"' . self::VALUE . '"}');
        $fetcher = $this->createMock(RequestFetcherInterface::class);
        $fetcher->method('fetchRequest')->willReturn($request);
        $client = ClientBuilder::create([
            'dsn' => 'http://public@example.com/1',
            'default_integrations' => false,
            'integrations' => [new RequestIntegration($fetcher)],
            'send_default_pii' => true,
            'max_request_body_size' => 'always',
            'before_send' => function (Event $event): ?Event {
                $this->events[] = $event;

                return null;
            },
        ])->getClient();
        MyTraceLightSdk::setCurrentHub(new Hub($client));

        $response = (new RaspMiddleware($this->createAgent(['mode' => 'block', 'decoys' => self::DECOYS])))->process($request, new class implements \Psr\Http\Server\RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                return new Response();
            }
        });

        $this->assertSame(403, $response->getStatusCode());
        $this->assertCount(2, $this->events);

        foreach ($this->events as $event) {
            $this->assertStringNotContainsString(self::VALUE, $this->serialize($event));
        }
    }

    private function serialize(Event $event): string
    {
        return (new PayloadSerializer(MyTraceLightSdk::getCurrentHub()->getClient()->getOptions()))->serialize($event);
    }
}
