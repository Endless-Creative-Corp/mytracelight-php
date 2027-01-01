<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

use MyTraceLight\Event;
use MyTraceLight\EventId;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Options;
use MyTraceLight\Rasp\Store\ApcuStore;
use MyTraceLight\Rasp\Store\FileStore;
use MyTraceLight\Rasp\Store\MemoryStore;
use MyTraceLight\Rasp\Store\StoreInterface;
use MyTraceLight\Severity;
use MyTraceLight\State\HubInterface;
use MyTraceLight\State\Scope;
use MyTraceLight\UserDataBag;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\UploadedFileInterface;

/**
 * Inspects requests, checks sinks against the inputs of the current request and reports detections. Most applications
 * use it through {@see Rasp}.
 *
 * Nothing but a {@see RaspBlockedException} leaves the public methods: when a check fails, the request goes on.
 */
final class Agent
{
    /**
     * Set to "1" on the transaction of a request with a detection, so that the server does not scan it again.
     */
    public const REPORTED_TAG = 'mytracelight.rasp.reported';

    /**
     * SAPIs that start every request from a clean state and run the shutdown functions after it.
     */
    private const PER_REQUEST_SAPIS = ['apache2handler', 'cgi-fcgi', 'cli-server', 'fpm-fcgi', 'litespeed'];

    /**
     * Seconds after which a long-running process looks for settings that another process stored.
     */
    private const RELOAD_INTERVAL = 5;

    private const MAX_REQUESTS = 4096;

    private const SINK_CATEGORIES = [
        'sql' => Category::SQLI,
        'exec' => Category::CMD_INJECTION,
        'file' => Category::PATH_TRAVERSAL,
        'http' => Category::SSRF,
    ];

    /**
     * @var Config
     */
    private $localConfig;

    /**
     * @var Config The local configuration with the remote settings
     */
    private $config;

    /**
     * @var float
     */
    private $reloadAt = 0.0;

    /**
     * @var StoreInterface|null
     */
    private $store;

    /**
     * @var ReportLimiter|null
     */
    private $limiter;

    /**
     * @var bool
     */
    private $isRefreshScheduled = false;

    /**
     * @var array<string, InspectedRequest> The current request of each runtime context
     */
    private $requests = [];

    public function __construct(?Config $config = null)
    {
        $this->localConfig = $this->config = $config ?? new Config();
    }

    /**
     * Returns the configuration in effect.
     */
    public function getConfig(): Config
    {
        $now = microtime(true);
        $remote = $this->localConfig->getRemote();

        if ($remote !== null && $now >= $this->reloadAt) {
            $this->reloadAt = $now + self::RELOAD_INTERVAL;

            try {
                $document = $remote->load($this->getStore(), $this->getClientOptions());
                $this->config = $document === null ? $this->localConfig : $this->localConfig->withRemote($document);
            } catch (\Throwable $exception) {
                $this->handleFailure($exception);
            }
        }

        return $this->config;
    }

    /**
     * Inspects the current request using the superglobals. Its inputs are kept for the sink checks until the next
     * request or a call to endRequest().
     *
     * @return Detection|null The detection that blocks the request
     */
    public function inspectGlobals(): ?Detection
    {
        $detection = $this->inspect(function (): ?InspectedRequest {
            $server = $_SERVER;
            $headers = [];

            foreach ($server as $name => $value) {
                if (\is_string($name) && strncmp($name, 'HTTP_', 5) === 0) {
                    $headers[strtr(strtolower(substr($name, 5)), '_', '-')] = $value;
                }
            }

            $authorization = self::findAuthorization($server);

            if ($authorization !== null) {
                $headers['authorization'] = $authorization;
            }

            return $this->createRequest($server, $headers, null, static function (string $contentType, int $maxBytes): string {
                // PHP does not provide the raw body of multipart requests.
                return InspectedRequest::isMultipart($contentType)
                    ? ''
                    : (string) file_get_contents('php://input', false, null, 0, max(0, $maxBytes));
            }, $_POST, self::findFileNames($_FILES), $_GET);
        });

        $this->refreshRemoteConfigAfterResponse();

        return $detection;
    }

    /**
     * Inspects a PSR-7 request. Its inputs are kept for the sink checks until the next request or a call to endRequest().
     *
     * @param string|null $body The first bytes of the body when the stream cannot be rewound
     *
     * @return Detection|null The detection that blocks the request
     */
    public function inspectServerRequest(ServerRequestInterface $request, ?string $body = null): ?Detection
    {
        return $this->inspect(function () use ($request, $body): ?InspectedRequest {
            $uri = $request->getUri();
            $server = [
                'REQUEST_METHOD' => $request->getMethod(),
                'REQUEST_URI' => $request->getRequestTarget(),
                'QUERY_STRING' => $uri->getQuery(),
                'CONTENT_TYPE' => $request->getHeaderLine('Content-Type'),
            ] + $request->getServerParams();
            $parsedBody = $request->getParsedBody();
            $fileNames = [];

            foreach ($request->getUploadedFiles() as $field => $files) {
                $files = [$files];

                array_walk_recursive($files, static function ($file) use (&$fileNames, $field): void {
                    if ($file instanceof UploadedFileInterface) {
                        $fileNames[] = [(string) $field, (string) $file->getClientFilename()];
                    }
                });
            }

            return $this->createRequest($server, $request->getHeaders(), null, static function (string $contentType, int $maxBytes) use ($request, $body): string {
                return $body ?? self::readBody($request, $maxBytes);
            }, \is_array($parsedBody) ? $parsedBody : [], $fileNames, $request->getQueryParams());
        });
    }

    /**
     * Inspects a request described by its parts, for frameworks that do not use PSR-7. Its inputs are kept for the sink
     * checks until the next request or a call to endRequest().
     *
     * @param array<array-key, mixed>           $server          REQUEST_METHOD, REQUEST_URI, QUERY_STRING and CONTENT_TYPE, as in $_SERVER
     * @param array<array-key, mixed>           $headers         Values, or lists of values, by header name
     * @param string|null                       $clientIp        Address of the client, if the framework determines it
     * @param callable(string, int): string     $body            Returns the raw body, given its content type and the inspection limit
     * @param array<array-key, mixed>           $form            Parsed form fields, used when there is no raw body
     * @param array<int, array{string, string}> $fileNames       Field and client file name of each upload
     * @param array<array-key, mixed>           $routeParameters Decoded parameters of the matched route
     *
     * @return Detection|null The detection that blocks the request
     */
    public function inspectParts(array $server, array $headers, ?string $clientIp, callable $body, array $form = [], array $fileNames = [], array $routeParameters = []): ?Detection
    {
        return $this->inspect(function () use ($server, $headers, $clientIp, $body, $form, $fileNames, $routeParameters): ?InspectedRequest {
            return $this->createRequest($server, $headers, $clientIp, $body, $form, $fileNames, [], $routeParameters);
        });
    }

    /**
     * Forgets the inputs of the current request. Long-running servers call it when a request ends; the middlewares do
     * it on their own.
     */
    public function endRequest(): void
    {
        unset($this->requests[$this->getContextId()]);
    }

    /**
     * Checks a statement about to be executed.
     *
     * @throws RaspBlockedException In block mode, when an input of the request changes the structure of the statement
     */
    public function checkSql(string $query): void
    {
        $this->check('sql', static function (?InspectedRequest $request) use ($query): iterable {
            $analyzer = new SqlAnalyzer($query);

            foreach ($request === null ? [] : $request->getInputs() as [$location, $name, $value]) {
                $match = $analyzer->findInjection($value);

                if ($match !== null) {
                    yield ['sqli.sink_structure', $location, $name, $query, $match[0], $match[1]];
                }
            }
        });
    }

    /**
     * Checks a command about to run.
     *
     * @param string        $command A shell command line (exec(), shell_exec(), system(), popen()), or the program when
     *                               $args is given
     * @param string[]|null $args    The arguments of a program started without a shell (proc_open() with an array)
     *
     * @throws RaspBlockedException In block mode, when an input of the request breaks out of its place in the command,
     *                              names the program or injects an option
     */
    public function checkCommand(string $command, ?array $args = null): void
    {
        $this->check('exec', static function (?InspectedRequest $request) use ($command, $args): iterable {
            $analyzer = new CommandAnalyzer($command, $args);

            foreach ($request === null ? [] : $request->getInputs() as [$location, $name, $value]) {
                $match = $analyzer->findInjection($value);

                if ($match !== null) {
                    yield [$match[0], $location, $name, $match[1], $match[2], $match[3]];
                }
            }
        });
    }

    /**
     * Checks a path about to be opened, and returns it cleaned and joined to the base directory. With a base directory,
     * a path that leaves it is a detection whether or not it came from the request; without one, only null bytes, and
     * ".." segments and stream wrappers that came from the request are.
     *
     * Symbolic links are not resolved.
     *
     * @throws RaspBlockedException In block mode
     */
    public function checkPath(string $path, ?string $baseDirectory = null): string
    {
        $base = $baseDirectory === null || $baseDirectory === '' ? null : $baseDirectory;

        $this->check('file', static function (?InspectedRequest $request) use ($path, $base): iterable {
            [$location, $name, $value] = self::findTaint($request, $path) ?? ['', '', ''];

            if (strpos($path, "\0") !== false) {
                yield ['traversal.sink_null_byte', $location, $name, $path, 0, \strlen($path)];
            }

            if ($base !== null) {
                $isEscape = PathCleaner::leavesBase($path);
            } else {
                $isEscape = ($value !== '' && preg_match('~(?:\A|[/\\\\])\.\.(?:[/\\\\]|\z)~', $path) === 1)
                    || (UrlAnalyzer::findDangerousScheme($value) !== null && strpos(ltrim($path), ltrim($value)) === 0);
            }

            if ($isEscape) {
                yield ['traversal.sink_escape', $location, $name, $path, 0, \strlen($path)];
            }
        });

        return PathCleaner::clean($path, $base);
    }

    /**
     * Checks a URL about to be requested. Redirects are not followed, so either turn them off or check every target.
     *
     * @throws RaspBlockedException In block mode, when the URL points to an internal or cloud metadata address and its
     *                              host came from the request (or always, depending on the "ssrf" option)
     */
    public function checkUrl(string $url): void
    {
        $this->check('http', static function (?InspectedRequest $request, Config $config) use ($url): iterable {
            $length = \strlen($url);

            foreach ($request === null ? [] : $request->getInputs() as [$location, $name, $value]) {
                if (UrlAnalyzer::findDangerousScheme($value) !== null && strpos(ltrim($url), ltrim($value)) === 0) {
                    yield ['ssrf.sink_internal', $location, $name, $url, 0, $length];
                }
            }

            foreach (UrlAnalyzer::findHosts($url) as $writtenHost) {
                $host = UrlAnalyzer::canonicalize($writtenHost);
                $taint = self::findHostTaint($request, $writtenHost) ?? self::findHostTaint($request, $host);

                if ($taint === null && !$config->checksEveryUrl()) {
                    continue;
                }

                [$location, $name] = $taint ?? ['', ''];
                $class = HostClassifier::classify($host);

                if ($class !== HostClassifier::PUBLIC_HOST) {
                    yield [$class === HostClassifier::METADATA ? 'ssrf.sink_metadata' : 'ssrf.sink_internal', $location, $name, $url, 0, $length];

                    continue;
                }

                foreach ($config->resolveHost($host) as $ip) {
                    $class = HostClassifier::classifyIp($ip);

                    if ($class !== HostClassifier::PUBLIC_HOST) {
                        $text = $url . ' -> ' . inet_ntop($ip);

                        yield [$class === HostClassifier::METADATA ? 'ssrf.sink_metadata' : 'ssrf.sink_internal', $location, $name, $text, 0, \strlen($text)];
                    }
                }
            }
        });
    }

    /**
     * Requests the settings of the project from MyTraceLight when they are due.
     */
    public function refreshRemoteConfig(): void
    {
        $remote = $this->localConfig->getRemote();

        if ($remote === null) {
            return;
        }

        try {
            $store = $this->getStore();

            // Without a shared store a new process would do this on every request.
            if (!$store->isShared() && self::isPerRequestRuntime()) {
                return;
            }

            if ($remote->refresh($store, $this->getClientOptions(), microtime(true))) {
                $this->reloadAt = 0.0;
            }
        } catch (\Throwable $exception) {
            $this->handleFailure($exception);
        }
    }

    /**
     * Requests the settings of the project once the response has been sent, or right away in a long-running process,
     * which has no such moment.
     */
    public function refreshRemoteConfigAfterResponse(): void
    {
        $remote = $this->localConfig->getRemote();

        if ($remote === null || $this->isRefreshScheduled) {
            return;
        }

        try {
            if (!$remote->isDue($this->getStore(), $this->getClientOptions(), microtime(true))) {
                return;
            }
        } catch (\Throwable $exception) {
            $this->handleFailure($exception);

            return;
        }

        if (!self::isPerRequestRuntime()) {
            $this->refreshRemoteConfig();

            return;
        }

        $this->isRefreshScheduled = true;

        register_shutdown_function(function (): void {
            // Registered from a shutdown function, this one runs after those of the application.
            register_shutdown_function(function (): void {
                if (\function_exists('fastcgi_finish_request')) {
                    fastcgi_finish_request();
                } elseif (\function_exists('litespeed_finish_request')) {
                    litespeed_finish_request();
                }

                $this->refreshRemoteConfig();
            });
        });
    }

    /**
     * @param callable(): (InspectedRequest|null) $createRequest
     */
    private function inspect(callable $createRequest): ?Detection
    {
        try {
            // The inputs of the previous request must not survive, whatever happens next.
            $this->endRequest();
            $request = $createRequest();

            if ($request === null) {
                return null;
            }

            if (\count($this->requests) >= self::MAX_REQUESTS) {
                array_shift($this->requests);
            }

            $this->requests[$this->getContextId()] = $request;
        } catch (\Throwable $exception) {
            $this->handleFailure($exception);

            return null;
        }

        $blocking = null;

        foreach ($request->getDetections() as $detection) {
            $this->handle($detection, $request->getConfig(), $request->hasDecoyCredential());

            if ($detection->blocked && $blocking === null) {
                $blocking = $detection;
            }
        }

        return $blocking;
    }

    /**
     * @param array<array-key, mixed>           $server
     * @param array<array-key, mixed>           $headers
     * @param callable(string, int): string     $readBody
     * @param array<array-key, mixed>           $form
     * @param array<int, array{string, string}> $fileNames
     * @param array<array-key, mixed>           $query
     * @param array<array-key, mixed>           $routeParameters
     */
    private function createRequest(array $server, array $headers, ?string $clientIp, callable $readBody, array $form, array $fileNames, array $query, array $routeParameters = []): ?InspectedRequest
    {
        $config = $this->getConfig();

        if ($config->isOff()) {
            return null;
        }

        $headers = array_change_key_case($headers);
        $method = self::getString($server, 'REQUEST_METHOD');
        $uri = self::getString($server, 'REQUEST_URI');
        // The request line may hold an absolute URL.
        $uri = preg_replace('~\A[a-z][a-z0-9+.-]*+://[^/?]*+~i', '', $uri) ?? $uri;
        [$path, $queryString] = explode('?', $uri, 2) + ['', ''];
        $packedIp = self::findClientIp($config, $server, $headers, $clientIp);

        if ($config->skipsRequest($method, $path, $packedIp)) {
            return null;
        }

        $request = new InspectedRequest($config, $method, $path, $packedIp);

        // First, so that every detection carries the user agent.
        foreach ($headers as $name => $values) {
            foreach (\is_array($values) ? $values : [$values] as $value) {
                if (\is_string($value) && $name !== 'cookie') {
                    $request->inspectHeader((string) $name, $value);
                }
            }
        }

        foreach ($routeParameters as $name => $value) {
            if (\is_string($value)) {
                $request->inspectRouteParameter((string) $name, $value);
            }
        }

        $request->inspectPath($path);

        $queryString = self::getString($server, 'QUERY_STRING') ?: $queryString;

        if ($queryString !== '') {
            $request->inspectQuery($queryString);
        } else {
            $request->inspectParameters('query', $query, \PHP_INT_MAX);
        }

        foreach ((array) ($headers['cookie'] ?? []) as $cookies) {
            if (\is_string($cookies)) {
                $request->inspectCookies($cookies);
            }
        }

        $maxBytes = $config->getMaxBodyBytes();
        $contentType = self::getString($server, 'CONTENT_TYPE');

        if ($maxBytes >= 0 && InspectedRequest::inspectsBody($contentType)) {
            $body = $readBody($contentType, $maxBytes);
            $request->inspectBody($contentType, $body);

            if ($body === '') {
                $request->inspectParameters('form', $form, $maxBytes);

                foreach ($fileNames as [$field, $fileName]) {
                    $request->inspectParameters('form', [$field . '.filename' => $fileName], $maxBytes);
                }
            }
        }

        return $request;
    }

    /**
     * @param array<array-key, mixed> $server
     * @param array<array-key, mixed> $headers
     */
    private static function findClientIp(Config $config, array $server, array $headers, ?string $clientIp): ?string
    {
        $header = $config->getClientIpHeader();
        $value = $header === null ? null : ($headers[strtolower($header)] ?? null);
        $value = \is_array($value) ? reset($value) : $value;
        $packedIp = \is_string($value) ? HostClassifier::parseIp(trim(explode(',', $value, 2)[0])) : null;

        return $packedIp ?? HostClassifier::parseIp($clientIp ?? self::getString($server, 'REMOTE_ADDR'));
    }

    /**
     * @param array<array-key, mixed> $files In the format of $_FILES
     *
     * @return array<int, array{string, string}>
     */
    private static function findFileNames(array $files): array
    {
        $fileNames = [];

        foreach ($files as $field => $file) {
            // "name" is stripped of its directories; "full_path" (PHP 8.1) is what the client sent.
            $names = \is_array($file) ? [$file['full_path'] ?? $file['name'] ?? null] : [];

            array_walk_recursive($names, static function ($name) use (&$fileNames, $field): void {
                if (\is_string($name)) {
                    $fileNames[] = [(string) $field, $name];
                }
            });
        }

        return $fileNames;
    }

    /**
     * Finds the Authorization header, which some web servers do not pass on as HTTP_AUTHORIZATION.
     *
     * @param array<array-key, mixed> $server
     */
    private static function findAuthorization(array $server): ?string
    {
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $key) {
            if (self::getString($server, $key) !== '') {
                return self::getString($server, $key);
            }
        }

        if (self::getString($server, 'PHP_AUTH_USER') !== '') {
            return 'Basic ' . base64_encode(self::getString($server, 'PHP_AUTH_USER') . ':' . self::getString($server, 'PHP_AUTH_PW'));
        }

        $headers = \function_exists('getallheaders') ? array_change_key_case(getallheaders()) : [];

        return isset($headers['authorization']) && \is_string($headers['authorization']) ? $headers['authorization'] : null;
    }

    private static function readBody(ServerRequestInterface $request, int $maxBytes): string
    {
        $stream = $request->getBody();

        if (!$stream->isSeekable() || !$stream->isReadable()) {
            return '';
        }

        $position = $stream->tell();

        try {
            $stream->rewind();

            return \GuzzleHttp\Psr7\Utils::copyToString($stream, $maxBytes);
        } finally {
            $stream->seek($position);
        }
    }

    /**
     * @param array<array-key, mixed> $values
     */
    private static function getString(array $values, string $key): string
    {
        $value = $values[$key] ?? '';

        return \is_string($value) ? $value : '';
    }

    /**
     * Returns the longest input that the text contains.
     *
     * @return array{string, string, string}|null
     */
    private static function findTaint(?InspectedRequest $request, string $text): ?array
    {
        $longest = null;

        foreach ($request === null ? [] : $request->getInputs() as $input) {
            $length = \strlen($input[2]);

            if ($length >= 2 && strpos($text, $input[2]) !== false && ($longest === null || $length > \strlen($longest[2]))) {
                $longest = $input;
            }
        }

        return $longest;
    }

    /**
     * Returns the input a host came from: one that contains the host, or one with a dot or colon that the host contains.
     *
     * @return array{string, string, string}|null
     */
    private static function findHostTaint(?InspectedRequest $request, string $host): ?array
    {
        if ($host === '') {
            return null;
        }

        foreach ($request === null ? [] : $request->getInputs() as $input) {
            $value = $input[2];

            if (stripos($value, $host) !== false || (\strlen($value) >= 4 && strpbrk($value, '.:') !== false && stripos($host, $value) !== false)) {
                return $input;
            }
        }

        return null;
    }

    /**
     * Runs a sink check, which yields its matches: rule, location and name of the input, text, start and end.
     *
     * @param callable(InspectedRequest|null, Config): iterable<array{string, string, string, string, int, int}> $findMatches
     */
    private function check(string $sink, callable $findMatches): void
    {
        try {
            $request = $this->requests[$this->getContextId()] ?? $this->requests['global'] ?? null;
            $config = $request === null ? $this->getConfig() : $request->getConfig();
            $detection = null;

            if ($config->getCategoryMode(self::SINK_CATEGORIES[$sink]) === Mode::OFF) {
                return;
            }

            foreach ($findMatches($request, $config) as [$rule, $location, $name, $text, $start, $end]) {
                $detection = new Detection($rule, $location, $name, Redactor::sample($text, $start, $end), $sink, $request);

                if (
                    $config->getRuleMode($rule) !== Mode::OFF
                    && !$config->allows($rule, $location, $name, $detection->method, $detection->route, $request === null ? null : $request->getPackedIp(), true)
                ) {
                    break;
                }

                $detection = null;
            }
        } catch (\Throwable $exception) {
            $this->handleFailure($exception);

            return;
        }

        if ($detection === null) {
            return;
        }

        $this->handle($detection, $config, $request !== null && $request->hasDecoyCredential());

        if ($detection->blocked) {
            throw new RaspBlockedException($detection);
        }
    }

    /**
     * Applies the mode, then reports the detection.
     */
    private function handle(Detection $detection, Config $config, bool $hidesRequest): void
    {
        $eventId = EventId::generate();
        $detection->mode = $config->getRuleMode($detection->rule);
        $detection->blocked = $detection->mode === Mode::BLOCK;
        $detection->eventId = (string) $eventId;

        try {
            $hub = $this->getHub();
            // Also when the event itself is not sent: an earlier one covers the attack.
            $this->markTransaction($hub);

            $suppressed = $this->getLimiter()->acquire($detection->rule . '|' . $detection->route . '|' . $detection->param, microtime(true), $detection->category === Category::DECOY);

            if ($suppressed !== null) {
                $this->report($hub, $eventId, $detection, $suppressed, $hidesRequest);
            }
        } catch (\Throwable $exception) {
            $this->handleFailure($exception);
        }

        $onDetection = $config->getOnDetection();

        if ($onDetection !== null) {
            try {
                $onDetection($detection);
            } catch (\Throwable $exception) {
                $this->handleFailure($exception);
            }
        }
    }

    private function markTransaction(HubInterface $hub): void
    {
        $transaction = $hub->getTransaction();

        if ($transaction !== null) {
            $transaction->setTags([self::REPORTED_TAG => '1']);
        } elseif (self::isPerRequestRuntime()) {
            // The transaction may start later; the scope ends with the request.
            $hub->configureScope(static function (Scope $scope): void {
                $scope->setTag(self::REPORTED_TAG, '1');
            });
        }
    }

    private function report(HubInterface $hub, EventId $eventId, Detection $detection, int $suppressed, bool $hidesRequest): void
    {
        $event = Event::createEvent($eventId);
        $event->setLevel(Severity::warning());
        $event->setLogger('mytracelight.rasp');
        $event->setMessage(\sprintf(
            'RASP %s %s in %s',
            $detection->blocked ? 'blocked' : 'detected',
            $detection->rule,
            $detection->sink !== '' ? $detection->sink : $detection->location
        ));

        if ($detection->route !== '') {
            $event->setTransaction($detection->method . ' ' . $detection->route);
            $event->setRequest(['method' => $detection->method, 'url' => $detection->route]);
        }

        if ($hidesRequest) {
            // The request integration only adds what is missing, and it would add the decoy credential.
            $event->setRequest($event->getRequest() + ['query_string' => '', 'cookies' => [], 'headers' => [], 'data' => []]);
        }

        $event->setFingerprint(['mytracelight-rasp', $detection->rule, $detection->route]);
        $event->setTag('mytracelight.rasp', '1');
        $event->setTag('rasp.rule', $detection->rule);
        $event->setTag('rasp.category', $detection->category);
        $event->setTag('rasp.blocked', $detection->blocked ? 'true' : 'false');

        if ($detection->sink !== '') {
            $event->setTag('rasp.sink', $detection->sink);
        }

        if ($detection->clientIp !== '') {
            $event->setUser(UserDataBag::createFromUserIpAddress($detection->clientIp));
        }

        $context = [
            'rule' => $detection->rule,
            'category' => $detection->category,
            'severity' => $detection->severity,
            'score' => $detection->score,
            'blocked' => $detection->blocked,
            'mode' => $detection->mode,
            'location' => $detection->location,
            'param' => $detection->param,
            'sample' => $detection->sample,
            'sink' => $detection->sink,
            'route' => $detection->route,
            'method' => $detection->method,
            'client_ip' => $detection->clientIp,
            'user_agent' => $detection->userAgent,
            'suppressed' => $suppressed,
        ];
        $span = $hub->getSpan();

        if ($span !== null) {
            $context['trace_id'] = (string) $span->getTraceId();
            $context['span_id'] = (string) $span->getSpanId();
        }

        $event->setContext('rasp', $context);
        $hub->captureEvent($event);
    }

    private function getHub(): HubInterface
    {
        return $this->localConfig->getHub() ?? MyTraceLightSdk::getCurrentHub();
    }

    private function getClientOptions(): ?Options
    {
        $client = $this->getHub()->getClient();

        return $client === null ? null : $client->getOptions();
    }

    private function getContextId(): string
    {
        return MyTraceLightSdk::getCurrentRuntimeContext()->getId();
    }

    private function getLimiter(): ReportLimiter
    {
        if ($this->limiter === null) {
            $options = $this->getClientOptions();
            $dsn = $options === null ? null : $options->getDsn();
            $key = 'reports-' . substr(hash('sha256', $dsn . "\0" . __DIR__), 0, 32);

            $this->limiter = new ReportLimiter($this->getStore(), $key, $this->localConfig);
        }

        return $this->limiter;
    }

    private function getStore(): StoreInterface
    {
        if ($this->store === null) {
            $directory = $this->localConfig->getCacheDir();

            if ($directory === null && ApcuStore::isAvailable()) {
                $this->store = new ApcuStore();
            } else {
                $this->store = FileStore::create($directory) ?? new MemoryStore();
            }
        }

        return $this->store;
    }

    private static function isPerRequestRuntime(): bool
    {
        return \in_array(\PHP_SAPI, self::PER_REQUEST_SAPIS, true);
    }

    private function handleFailure(\Throwable $exception): void
    {
        if (MyTraceLightSdk::isCancellation($exception)) {
            throw $exception;
        }

        try {
            $options = $this->getClientOptions();

            if ($options !== null) {
                $options->getLoggerOrNullLogger()->error('Runtime protection failed, the request goes on.', ['exception' => $exception]);
            }
        } catch (\Throwable $loggerException) {
            // Nothing is left to report it with.
        }
    }
}
