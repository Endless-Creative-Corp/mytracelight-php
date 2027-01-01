<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

use GuzzleHttp\Psr7\AppendStream;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * PSR-15 middleware. It needs the psr/http-server-middleware package.
 */
final class RaspMiddleware implements MiddlewareInterface
{
    /**
     * @var Agent|null
     */
    private $agent;

    /**
     * @param Agent|null $agent Defaults to the agent of {@see Rasp::init()}
     */
    public function __construct(?Agent $agent = null)
    {
        $this->agent = $agent;
    }

    /**
     * {@inheritdoc}
     */
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $agent = $this->agent ?? Rasp::getAgent();

        [$request, $body] = $this->bufferBody($request, $agent->getConfig()->getMaxBodyBytes());

        try {
            $detection = $agent->inspectServerRequest($request, $body);

            if ($detection !== null) {
                return $this->createResponse($agent, $detection);
            }

            return $handler->handle($request);
        } catch (RaspBlockedException $exception) {
            return $this->createResponse($agent, $exception->getDetection());
        } finally {
            $agent->endRequest();
            $agent->refreshRemoteConfigAfterResponse();
        }
    }

    /**
     * Reads the start of a body that cannot be rewound and puts it back in front of the rest.
     *
     * @return array{ServerRequestInterface, string|null}
     */
    private function bufferBody(ServerRequestInterface $request, int $maxBytes): array
    {
        $stream = $request->getBody();

        if ($stream->isSeekable() || !$stream->isReadable() || $maxBytes < 0 || !InspectedRequest::inspectsBody($request->getHeaderLine('Content-Type'))) {
            return [$request, null];
        }

        $body = '';

        try {
            while (\strlen($body) < $maxBytes && !$stream->eof()) {
                $body .= $stream->read($maxBytes - \strlen($body));
            }
        } catch (\RuntimeException $exception) {
            // The application gets the same error when it reads the rest.
        }

        return [$request->withBody(new AppendStream([Utils::streamFor($body), $stream])), $body];
    }

    private function createResponse(Agent $agent, Detection $detection): ResponseInterface
    {
        return new Response($agent->getConfig()->getBlockStatus(), BlockResponse::getHeaders($detection), BlockResponse::getBody($detection));
    }
}
