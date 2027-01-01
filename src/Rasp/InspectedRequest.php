<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Carries a request through inspection and keeps its inputs for the sink checks.
 *
 * @internal
 */
final class InspectedRequest
{
    private const CREDENTIAL_HEADERS = ['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'x-auth-token', 'x-csrf-token', 'x-xsrf-token'];

    private const DECOY_LOCATIONS = ['query', 'form', 'json', 'cookie'];

    private const MAX_HITS = 8;

    /**
     * The nesting limit of json_decode(): the application cannot read deeper documents either.
     */
    private const MAX_JSON_DEPTH = 512;

    private const MAX_NAME_LENGTH = 256;

    private const MAX_DECOY_CANDIDATES = 200;

    private const PLAIN_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-';

    /**
     * @var Config
     */
    private $config;

    /**
     * @var string
     */
    private $method;

    /**
     * @var string
     */
    private $route;

    /**
     * @var string|null
     */
    private $packedIp;

    /**
     * @var string
     */
    private $userAgent = '';

    /**
     * @var array<int, array{string, string, string}> Location, name and value
     */
    private $inputs = [];

    /**
     * @var array<string, Detection> Detections by rule
     */
    private $detections = [];

    /**
     * @var array<int, string[]> Active rules by the scope they are needed for
     */
    private $rules = [];

    /**
     * @var int
     */
    private $decoyCandidates = 0;

    public function __construct(Config $config, string $method, string $route, ?string $packedIp)
    {
        $this->config = $config;
        $this->method = $method;
        $this->route = $route;
        $this->packedIp = $packedIp;
    }

    public function getConfig(): Config
    {
        return $this->config;
    }

    public function getMethod(): string
    {
        return $this->method;
    }

    public function getRoute(): string
    {
        return $this->route;
    }

    public function getPackedIp(): ?string
    {
        return $this->packedIp;
    }

    public function getClientIp(): ?string
    {
        $ip = $this->packedIp === null ? false : inet_ntop($this->packedIp);

        return $ip === false ? null : $ip;
    }

    public function getUserAgent(): string
    {
        return $this->userAgent;
    }

    /**
     * @return array<int, array{string, string, string}> Location, name and value
     */
    public function getInputs(): array
    {
        return $this->inputs;
    }

    /**
     * @return array<string, Detection>
     */
    public function getDetections(): array
    {
        return $this->detections;
    }

    /**
     * Whether the request holds a decoy credential, which must not be repeated anywhere.
     */
    public function hasDecoyCredential(): bool
    {
        return isset($this->detections[Rules::DECOY_CREDENTIAL]);
    }

    /**
     * Inspects the raw request path, which is still percent-encoded.
     */
    public function inspectPath(string $path): void
    {
        if ($this->config->getDecoys()->containsPath($path)) {
            $this->addDecoy(Rules::DECOY_PATH, 'path', '', Redactor::sample($path, 0, \strlen($path)));
        }

        if (self::isPlain(str_replace('/', '', $path))) {
            return;
        }

        foreach (explode('/', $path) as $segment) {
            $this->keep('path', 'path', rawurldecode($segment));
        }

        $this->scan('path', 'path', $path, Rules::SCOPE_INPUT);
    }

    /**
     * Inspects a decoded route parameter. Call it before inspectPath(), so that detections carry its name.
     */
    public function inspectRouteParameter(string $name, string $value): void
    {
        $this->inspectInput('path', $name, $value);
    }

    /**
     * Inspects a raw query string, or a body in the same format.
     */
    public function inspectQuery(string $query, string $location = 'query'): void
    {
        foreach (explode('&', $query) as $pair) {
            $parts = explode('=', $pair, 2);
            $name = urldecode($parts[0]);

            $this->inspectInput($location, $name, urldecode($parts[1] ?? ''));
            $this->inspectName($location, $name);
        }
    }

    /**
     * Inspects parameters that PHP or a framework parsed, up to the given number of bytes.
     *
     * @param array<array-key, mixed> $parameters
     */
    public function inspectParameters(string $location, array $parameters, int $maxBytes): void
    {
        $this->walkParameters($location, $parameters, '', $maxBytes);
    }

    /**
     * Inspects one header. Credentials are skipped and User-Agent is only checked for scanners.
     */
    public function inspectHeader(string $name, string $value): void
    {
        $name = strtolower($name);

        if ($value === '') {
            return;
        }

        if (\in_array($name, self::CREDENTIAL_HEADERS, true)) {
            $this->findDecoyCredential($name, $value);

            return;
        }

        if ($name === 'user-agent') {
            $this->userAgent = $value;
            $this->inputs[] = ['header', $name, $value];
            $this->scan('header', $name, $value, Rules::SCOPE_USER_AGENT);
        } elseif (\in_array($name, $this->config->getInspectHeaders(), true)) {
            $this->inspectInput('header', $name, $value);
        } elseif (strpos($value, '${') !== false || strpos($value, '()') !== false) {
            // Only the payloads that target the server itself (Log4Shell, Shellshock).
            $this->scan('header', $name, $value, Rules::SCOPE_ANY_HEADER);
        }
    }

    /**
     * Inspects a raw Cookie header.
     */
    public function inspectCookies(string $header): void
    {
        foreach (explode(';', $header) as $cookie) {
            $parts = explode('=', trim($cookie), 2);

            $this->inspectInput('cookie', $parts[0], urldecode($parts[1] ?? ''));
        }
    }

    /**
     * Whether a body of this content type is inspected.
     */
    public static function inspectsBody(string $contentType): bool
    {
        return preg_match('~\A(?:|application/(?:json|x-www-form-urlencoded|graphql).*|multipart/form-data.*|text/.*|.*\+json|.*[/+]xml)\z~is', self::mediaType($contentType)) === 1;
    }

    public static function isMultipart(string $contentType): bool
    {
        return stripos(self::mediaType($contentType), 'multipart/form-data') === 0;
    }

    /**
     * Inspects a raw body according to its content type, up to the configured size. Multipart fields and file names are
     * inspected, file contents are not.
     */
    public function inspectBody(string $contentType, string $body): void
    {
        $maxBytes = $this->config->getMaxBodyBytes();

        if ($maxBytes < 0 || $body === '' || !self::inspectsBody($contentType)) {
            return;
        }

        $body = substr($body, 0, $maxBytes);
        $type = strtolower(self::mediaType($contentType));

        if (strpos($type, 'application/json') === 0 || substr($type, -5) === '+json') {
            $this->inspectJson($body);
        } elseif ($type === '') {
            if (preg_match('~\A[ \t\r\n]*+[{\[]~', $body) === 1) {
                $this->inspectJson($body);
            }
        } elseif (strpos($type, 'application/x-www-form-urlencoded') === 0) {
            $this->inspectQuery($body, 'form');
        } elseif (strpos($type, 'multipart/form-data') === 0) {
            $this->inspectMultipart($contentType, $body);
        } else {
            $this->inspectInput('body', 'body', $body);
        }
    }

    private static function mediaType(string $contentType): string
    {
        return trim(explode(';', $contentType, 2)[0]);
    }

    private static function isPlain(string $value): bool
    {
        // No rule matches such a value, and it cannot change the structure of a statement, a command or a path.
        return strspn($value, self::PLAIN_CHARS) === \strlen($value);
    }

    private function inspectInput(string $location, string $name, string $value): void
    {
        // Before the check for plain values, which most credentials are.
        if (
            \in_array($location, self::DECOY_LOCATIONS, true)
            && $this->config->getDecoys()->hasValues()
            && $this->decoyCandidates < self::MAX_DECOY_CANDIDATES
            && Decoys::isCandidate($value)
        ) {
            ++$this->decoyCandidates;

            if ($this->checkDecoyValue($location, $name, $value)) {
                return;
            }
        }

        if (self::isPlain($value)) {
            return;
        }

        $this->keep($location, $name, $value);
        $this->scan($location, $name, $value, Rules::SCOPE_INPUT);
    }

    /**
     * Looks for a decoy in a header that holds credentials. This is the only use of these headers.
     */
    private function findDecoyCredential(string $name, string $value): void
    {
        if (!$this->config->getDecoys()->hasValues()) {
            return;
        }

        $credentials = [];

        if ($name === 'x-api-key' || $name === 'x-auth-token') {
            $credentials = [$value];
        } elseif ($name === 'authorization' && preg_match('~\A\s*+(bearer|basic)\s++(\S++)\s*+\z~i', $value, $match) === 1) {
            $credentials = strtolower($match[1]) === 'bearer' ? [$match[2]] : explode(':', (string) base64_decode($match[2]), 2);
        }

        foreach ($credentials as $credential) {
            $this->checkDecoyValue('header', $name, $credential);
        }
    }

    /**
     * @return bool Whether the value is a decoy that has been detected
     */
    private function checkDecoyValue(string $location, string $name, string $value): bool
    {
        return $this->config->getDecoys()->containsValue($value)
            && $this->addDecoy(Rules::DECOY_CREDENTIAL, $location, $name, '[decoy credential]');
    }

    private function addDecoy(string $rule, string $location, string $name, string $sample): bool
    {
        if (
            $this->config->getRuleMode($rule) === Mode::OFF
            || $this->config->allows($rule, $location, $name, $this->method, $this->route, $this->packedIp, false)
        ) {
            return false;
        }

        if (!isset($this->detections[$rule])) {
            $this->detections[$rule] = new Detection($rule, $location, $name, $sample, '', $this);
        }

        return true;
    }

    /**
     * Finds payloads in parameter names (`?<script>=1`).
     */
    private function inspectName(string $location, string $name): void
    {
        if (!self::isPlain($name)) {
            $this->scan($location, $name, $name, Rules::SCOPE_INPUT);
        }
    }

    private function keep(string $location, string $name, string $value): void
    {
        if (self::isPlain($value)) {
            return;
        }

        $this->inputs[] = [$location, $name, $value];

        // Frameworks trim inputs: without this, a trailing space would hide an input from the sink checks.
        $trimmed = trim($value);

        if ($trimmed !== $value && !self::isPlain($trimmed)) {
            $this->inputs[] = [$location, $name, $trimmed];
        }
    }

    private function scan(string $location, string $name, string $value, int $scope): void
    {
        if ($value === '' || \count($this->detections) >= self::MAX_HITS) {
            return;
        }

        foreach (Normalizer::getForms($value) as $text) {
            $this->matchRules($location, $name, $text, $scope);
        }
    }

    private function matchRules(string $location, string $name, string $text, int $scope): void
    {
        // No rule but the null byte one matches so little: a quick way out for bodies full of tiny values.
        if (\strlen($text) < 3 && strpos($text, "\0") === false) {
            return;
        }

        foreach ($this->getRules($scope) as $rule) {
            if (isset($this->detections[$rule])) {
                continue;
            }

            $match = Detector::detect($rule, $text);

            if ($match === null || $this->config->allows($rule, $location, $name, $this->method, $this->route, $this->packedIp, false)) {
                continue;
            }

            $this->detections[$rule] = new Detection($rule, $location, $name, Redactor::sample(...$match), '', $this);
        }
    }

    /**
     * @return string[]
     */
    private function getRules(int $scope): array
    {
        if (!isset($this->rules[$scope])) {
            $this->rules[$scope] = array_filter(Rules::ids(), function (string $rule) use ($scope): bool {
                return \in_array(Rules::ALL[$rule][3], [$scope, Rules::SCOPE_ANY_HEADER], true) && $this->config->getRuleMode($rule) !== Mode::OFF;
            });
        }

        return $this->rules[$scope];
    }

    /**
     * @param array<array-key, mixed> $parameters
     */
    private function walkParameters(string $location, array $parameters, string $prefix, int &$maxBytes): void
    {
        foreach ($parameters as $key => $value) {
            if ($maxBytes <= 0) {
                return;
            }

            $name = $prefix === '' ? (string) $key : $prefix . '[' . $key . ']';
            $maxBytes -= \strlen((string) $key) + 1;

            $this->inspectName($location, (string) $key);

            if (\is_array($value)) {
                $this->walkParameters($location, $value, $name, $maxBytes);
            } elseif (\is_string($value)) {
                $this->inspectInput($location, $name, substr($value, 0, max(0, $maxBytes)));
                $maxBytes -= \strlen($value);
            }
        }
    }

    /**
     * Walks a JSON document, which may be cut by the size limit, and inspects its strings. They are named by the path of
     * their keys without array indexes ("post.body").
     */
    private function inspectJson(string $json): void
    {
        $length = \strlen($json);
        $isObject = [];
        $names = [];
        $keys = [];
        $depth = -1;
        $expectsKey = false;

        for ($i = 0; $i < $length; ++$i) {
            $i += strcspn($json, '{}[],"', $i);

            if ($i >= $length) {
                return;
            }

            switch ($json[$i]) {
                case '{':
                case '[':
                    if ($depth + 1 >= self::MAX_JSON_DEPTH) {
                        return;
                    }

                    $name = $depth < 0 ? '' : self::joinName($names[$depth], $keys[$depth]);
                    $expectsKey = $json[$i] === '{';
                    ++$depth;
                    $isObject[$depth] = $expectsKey;
                    $names[$depth] = $name;
                    $keys[$depth] = '';
                    break;
                case '}':
                case ']':
                    if ($depth < 0) {
                        return;
                    }

                    --$depth;
                    $expectsKey = false;
                    break;
                case ',':
                    $expectsKey = $depth >= 0 && $isObject[$depth];
                    break;
                default:
                    $end = self::findJsonStringEnd($json, $i + 1, $length);
                    $value = self::unescapeJson(substr($json, $i + 1, $end - $i - 1));
                    $i = $end;

                    if ($expectsKey) {
                        $keys[$depth] = $value;
                        $expectsKey = false;
                    } else {
                        $this->inspectInput('json', $depth < 0 ? '' : self::joinName($names[$depth], $keys[$depth]), $value);
                    }
            }
        }
    }

    private static function joinName(string $parent, string $key): string
    {
        return substr($parent === '' || $key === '' ? $parent . $key : $parent . '.' . $key, 0, self::MAX_NAME_LENGTH);
    }

    private static function findJsonStringEnd(string $json, int $i, int $length): int
    {
        while ($i < $length) {
            $i += strcspn($json, '"\\', $i);

            if ($i < $length && $json[$i] === '"') {
                return $i;
            }

            $i += 2;
        }

        return $length;
    }

    private static function unescapeJson(string $value): string
    {
        if (strpos($value, '\\') === false) {
            return $value;
        }

        $decoded = json_decode('"' . $value . '"');

        if (\is_string($decoded)) {
            return $decoded;
        }

        // The string is invalid or cut by the size limit. The normalizer decodes the \uXXXX escapes that are left.
        return strtr($value, ['\\\\' => '\\', '\\"' => '"', '\\/' => '/', '\\n' => "\n", '\\t' => "\t", '\\r' => "\r", '\\b' => "\x08", '\\f' => "\f"]);
    }

    private function inspectMultipart(string $contentType, string $body): void
    {
        if (preg_match('~;[ \t]*+boundary=(?:"([^"]{1,200}+)"|([^; \t]{1,200}+))~i', $contentType, $match) !== 1) {
            return;
        }

        $parts = explode("\r\n--" . ($match[2] ?? $match[1]), "\r\n" . $body);

        foreach (\array_slice($parts, 1) as $part) {
            if (strncmp($part, '--', 2) === 0) {
                return;
            }

            $sections = explode("\r\n\r\n", $part, 2);

            if (
                \count($sections) < 2
                || preg_match('~\r\ncontent-disposition:([^\r]{0,4096}+)~i', $sections[0], $disposition) !== 1
            ) {
                continue;
            }

            $name = self::findDispositionParameter($disposition[1], 'name') ?? '';
            $fileName = self::findDispositionParameter($disposition[1], 'filename');

            if ($fileName === null) {
                $this->inspectInput('form', $name, $sections[1]);
            } else {
                $this->inspectInput('form', $name . '.filename', $fileName);
            }
        }
    }

    private static function findDispositionParameter(string $disposition, string $name): ?string
    {
        if (preg_match('~;[ \t]*+' . $name . '=(?:"([^"]*+)|([^; \t]*+))~i', $disposition, $match) !== 1) {
            return null;
        }

        return $match[2] ?? $match[1];
    }
}
