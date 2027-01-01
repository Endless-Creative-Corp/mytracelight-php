<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Rasp;

use GuzzleHttp\Psr7\NoSeekStream;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\ServerRequest;
use GuzzleHttp\Psr7\UploadedFile;
use GuzzleHttp\Psr7\Utils;
use MyTraceLight\Rasp\Agent;
use MyTraceLight\Rasp\BlockResponse;
use MyTraceLight\Rasp\RaspMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class RaspMiddlewareTest extends RaspTestCase
{
    public function testRequestPassesInMonitorMode(): void
    {
        $response = $this->process($this->createAgent(), new ServerRequest('POST', '/search?q=%3Cscript%3E', ['Content-Type' => 'application/json'], '{"comment":"hello"}'));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('{"comment":"hello"}', (string) $response->getBody());
        $this->assertCount(1, $this->events);
    }

    public function testRequestIsBlocked(): void
    {
        $agent = $this->createAgent(['mode' => 'block']);
        $response = $this->process($agent, new ServerRequest('POST', '/', ['Content-Type' => 'application/json'], '{"bio":"\u003cscript\u003e"}'));
        $body = json_decode((string) $response->getBody(), true);

        $this->assertSame(403, $response->getStatusCode());
        $this->assertSame('application/json', $response->getHeaderLine('Content-Type'));
        $this->assertSame((string) $this->events[0]->getId(), $response->getHeaderLine(BlockResponse::REQUEST_ID_HEADER));
        $this->assertSame([
            'error' => 'request blocked by application security policy',
            'request_id' => (string) $this->events[0]->getId(),
        ], $body);
    }

    public function testBodyThatCannotBeRewoundStaysComplete(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'max_body_bytes' => 16]);
        $body = str_repeat('a', 100) . '<script>';
        $request = new ServerRequest('POST', '/', ['Content-Type' => 'text/plain'], new NoSeekStream(Utils::streamFor($body)));

        $this->assertSame($body, (string) $this->process($agent, $request)->getBody());

        $request = new ServerRequest('POST', '/', ['Content-Type' => 'text/plain'], new NoSeekStream(Utils::streamFor('<script>')));

        $this->assertSame(403, $this->process($agent, $request)->getStatusCode());
    }

    public function testParsedMultipartBodyIsInspected(): void
    {
        $agent = $this->createAgent();
        $request = (new ServerRequest('POST', '/', ['Content-Type' => 'multipart/form-data; boundary=x']))
            ->withParsedBody(['comment' => '<script>'])
            ->withUploadedFiles(['docs' => [new UploadedFile(Utils::streamFor('x'), 1, \UPLOAD_ERR_OK, '../../etc/passwd')]]);

        $this->process($agent, $request);

        $this->assertSame(['comment', 'docs.filename'], array_map(static function ($event): string {
            return $event->getContexts()['rasp']['param'];
        }, $this->events));
    }

    public function testBlockedSinkBecomesABlockResponse(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'disabled_rules' => ['sqli.tautology']]);
        $request = new ServerRequest('GET', '/?id=1%20or%201%3D1');
        $sink = static function () use ($agent): void {
            $agent->checkSql('SELECT * FROM t WHERE id = 1 or 1=1');
        };
        $response = $this->process($agent, $request, $sink);

        $this->assertSame(403, $response->getStatusCode());
        $this->assertNotSame('', $response->getHeaderLine(BlockResponse::REQUEST_ID_HEADER));

        // The request is over.
        $sink();
    }

    private function process(Agent $agent, ServerRequestInterface $request, ?callable $sink = null): ResponseInterface
    {
        return (new RaspMiddleware($agent))->process($request, new class($sink) implements RequestHandlerInterface {
            /**
             * @var callable|null
             */
            private $sink;

            public function __construct(?callable $sink)
            {
                $this->sink = $sink;
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                if ($this->sink !== null) {
                    ($this->sink)();
                }

                return new Response(200, [], $request->getBody()->getContents());
            }
        });
    }
}
