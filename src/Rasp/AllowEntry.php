<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * An allowlist entry. Every field it has must match.
 *
 * @internal
 */
final class AllowEntry
{
    private const LOCATIONS = ['query', 'path', 'header', 'cookie', 'form', 'json', 'body'];

    /**
     * @var string
     */
    private $route;

    /**
     * @var string
     */
    private $method;

    /**
     * @var array{string, int}|null Packed address and prefix length
     */
    private $network;

    /**
     * @var string
     */
    private $location = '';

    /**
     * @var string
     */
    private $param;

    /**
     * @var string[]
     */
    private $categories;

    /**
     * @var string[]
     */
    private $rules;

    /**
     * @var bool
     */
    private $includeSinks;

    /**
     * @param array<array-key, mixed> $entry
     * @param array{string, int}|null $network
     */
    private function __construct(array $entry, ?array $network)
    {
        $this->route = self::string($entry, 'route');
        $this->method = strtoupper(self::string($entry, 'method'));
        $this->network = $network;
        $this->param = strtolower(self::string($entry, 'param'));
        $this->categories = self::strings($entry, 'categories');
        $this->rules = self::strings($entry, 'rules');
        $this->includeSinks = ($entry['include_sinks'] ?? $entry['includeSinks'] ?? false) === true;

        $parts = explode(':', $this->param, 2);

        if (\count($parts) === 2 && \in_array($parts[0], self::LOCATIONS, true)) {
            [$this->location, $this->param] = $parts;
        }
    }

    /**
     * Creates the entries of an allowlist. Entries with an invalid address or without any condition are left out, so
     * that a mistake never allows more than intended.
     *
     * @param mixed $allowlist
     *
     * @return self[]
     */
    public static function createList($allowlist): array
    {
        $entries = [];

        foreach (\is_array($allowlist) ? $allowlist : [] as $fields) {
            if (!\is_array($fields)) {
                continue;
            }

            $ip = self::string($fields, 'ip');
            $network = $ip === '' ? null : self::parseNetwork($ip);

            if ($ip !== '' && $network === null) {
                continue;
            }

            $entry = new self($fields, $network);

            if (!$entry->coversWholeRequest() || $entry->route !== '' || $entry->method !== '' || $entry->network !== null) {
                $entries[] = $entry;
            }
        }

        return $entries;
    }

    public function coversWholeRequest(): bool
    {
        return $this->param === '' && $this->location === '' && $this->categories === [] && $this->rules === [];
    }

    public function matchesRequest(string $method, string $route, ?string $packedIp): bool
    {
        if ($this->method !== '' && $this->method !== strtoupper($method)) {
            return false;
        }

        if ($this->route !== '' && !self::matches($this->route, $route)) {
            return false;
        }

        return $this->network === null
            || ($packedIp !== null && HostClassifier::isInNetwork($packedIp, $this->network[0], $this->network[1]));
    }

    public function matchesDetection(string $rule, string $location, string $param, bool $isSink): bool
    {
        if ($isSink && !$this->includeSinks) {
            return false;
        }

        if ($this->categories !== [] && !\in_array(Rules::ALL[$rule][0], $this->categories, true)) {
            return false;
        }

        if ($this->rules !== [] && !\in_array($rule, $this->rules, true)) {
            return false;
        }

        if ($this->location !== '' && $this->location !== $location) {
            return false;
        }

        return ($this->location === '' && $this->param === '') || self::matches($this->param, strtolower($param));
    }

    private static function matches(string $pattern, string $value): bool
    {
        if (substr($pattern, -1) === '*') {
            return strncmp($value, $pattern, \strlen($pattern) - 1) === 0;
        }

        return $value === $pattern;
    }

    /**
     * @return array{string, int}|null
     */
    private static function parseNetwork(string $network): ?array
    {
        $parts = explode('/', $network, 2);
        $ip = HostClassifier::parseIp($parts[0]);

        if ($ip === null) {
            return null;
        }

        $bits = 8 * \strlen($ip);

        if (!isset($parts[1])) {
            return [$ip, $bits];
        }

        return ctype_digit($parts[1]) && (int) $parts[1] <= $bits ? [$ip, (int) $parts[1]] : null;
    }

    /**
     * @param array<array-key, mixed> $entry
     */
    private static function string(array $entry, string $key): string
    {
        $value = $entry[$key] ?? '';

        return \is_string($value) ? trim($value) : '';
    }

    /**
     * @param array<array-key, mixed> $entry
     *
     * @return string[]
     */
    private static function strings(array $entry, string $key): array
    {
        $value = $entry[$key] ?? [];

        return \is_array($value) ? array_values(array_filter($value, 'is_string')) : [];
    }
}
