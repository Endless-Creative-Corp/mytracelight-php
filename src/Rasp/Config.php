<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

use MyTraceLight\State\HubInterface;

/**
 * Configures an {@see Agent}. Without options every category is monitored.
 *
 * Options:
 *  - mode: "monitor" (default), "block" or "off", for every category that is not in "categories"
 *  - categories: modes by category, e.g. ["sqli" => "block"]
 *  - disabled_rules: rule ids to turn off, e.g. ["xss.dom_sink"]
 *  - allowlist: entries with any of route ("/blog/*"), method, ip (address or CIDR), param ("json:post.body"),
 *    categories and rules; every given field must match. An entry with only a route, method or ip skips the inspection of
 *    the request. Entries do not apply to sink checks unless include_sinks is true
 *  - decoys: "paths" and "values" (credentials of 16 to 256 characters) that no legitimate client uses, and whose use is
 *    an attack. They are hashed right away. The mode of the "decoy" category applies
 *  - max_body_bytes: body inspection limit, 64 KiB by default; a negative value disables it
 *  - inspect_headers: headers that get every input rule; by default referer, x-forwarded-host, x-original-url and
 *    x-rewrite-url. Credential headers are never inspected
 *  - client_ip_header: header with the client address. Only set it behind a proxy that overwrites the header
 *  - ssrf: "tainted" (default) checks outbound requests whose host came from the request, "always" checks every one
 *  - resolve_hosts: whether checkUrl() resolves host names to find those that point inside, true by default
 *  - host_resolver: callable that returns the IP addresses of a host name, instead of the resolver of the system
 *  - reports_per_minute, report_burst: limits of the events sent, 60 and 20 by default; a negative rate has no limit
 *  - dedupe_window: seconds in which one event is sent per rule, route and parameter, 30 by default
 *  - block_status: response status of blocked requests, 403 by default
 *  - remote: {@see RemoteConfig}, or its options, to use the settings of the project in MyTraceLight
 *  - cache_dir: directory for the state shared by PHP processes when APCu is not available
 *  - hub: receives the events; the current hub by default
 *  - on_detection: called with every {@see Detection}, including those that are not reported
 */
final class Config
{
    private const DEFAULT_INSPECT_HEADERS = ['referer', 'x-forwarded-host', 'x-original-url', 'x-rewrite-url'];

    /**
     * @var string
     */
    private $mode;

    /**
     * @var array<string, string>
     */
    private $categories;

    /**
     * @var string[]
     */
    private $disabledRules;

    /**
     * @var AllowEntry[]
     */
    private $allowlist;

    /**
     * @var Decoys
     */
    private $decoys;

    /**
     * @var int
     */
    private $maxBodyBytes;

    /**
     * @var string[]
     */
    private $inspectHeaders;

    /**
     * @var string|null
     */
    private $clientIpHeader;

    /**
     * @var bool
     */
    private $ssrfAlways;

    /**
     * @var bool
     */
    private $resolveHosts;

    /**
     * @var (callable(string): mixed)|null
     */
    private $hostResolver;

    /**
     * @var int
     */
    private $reportsPerMinute;

    /**
     * @var int
     */
    private $reportBurst;

    /**
     * @var float
     */
    private $dedupeWindow;

    /**
     * @var int
     */
    private $blockStatus;

    /**
     * @var RemoteConfig|null
     */
    private $remote;

    /**
     * @var string|null
     */
    private $cacheDir;

    /**
     * @var HubInterface|null
     */
    private $hub;

    /**
     * @var (callable(Detection): mixed)|null
     */
    private $onDetection;

    /**
     * @param array<string, mixed> $options
     *
     * @throws \InvalidArgumentException If a mode, a category or the SSRF policy does not exist
     */
    public function __construct(array $options = [])
    {
        $this->mode = self::parseMode($options['mode'] ?? null);
        $this->categories = self::parseCategories($options['categories'] ?? []);
        $this->disabledRules = self::strings($options['disabled_rules'] ?? []);
        $this->allowlist = AllowEntry::createList($options['allowlist'] ?? []);
        $this->decoys = Decoys::fromPlain($options['decoys'] ?? null);
        $this->maxBodyBytes = self::int($options['max_body_bytes'] ?? null, 65536);
        $this->inspectHeaders = array_map('strtolower', self::strings($options['inspect_headers'] ?? self::DEFAULT_INSPECT_HEADERS));
        $this->clientIpHeader = self::string($options['client_ip_header'] ?? null);
        $this->ssrfAlways = self::parseSsrf($options['ssrf'] ?? null);
        $this->resolveHosts = ($options['resolve_hosts'] ?? true) !== false;

        $hostResolver = $options['host_resolver'] ?? null;
        $this->hostResolver = \is_callable($hostResolver) ? $hostResolver : null;
        $this->reportsPerMinute = self::int($options['reports_per_minute'] ?? null, 60);
        $this->reportBurst = self::int($options['report_burst'] ?? null, 20);
        $this->dedupeWindow = is_numeric($options['dedupe_window'] ?? null) && $options['dedupe_window'] > 0 ? (float) $options['dedupe_window'] : 30.0;
        $this->blockStatus = self::int($options['block_status'] ?? null, 403);
        $this->cacheDir = self::string($options['cache_dir'] ?? null);

        $remote = $options['remote'] ?? null;
        $this->remote = \is_array($remote) ? RemoteConfig::fromOptions($remote) : ($remote instanceof RemoteConfig ? $remote : null);

        $hub = $options['hub'] ?? null;
        $this->hub = $hub instanceof HubInterface ? $hub : null;

        $onDetection = $options['on_detection'] ?? null;
        $this->onDetection = \is_callable($onDetection) ? $onDetection : null;
    }

    /**
     * Returns this configuration with the settings of the server applied. Absent settings keep the local value; the
     * disabled rules and the allowlist are added to the local ones, the decoys replace them.
     *
     * @param array<array-key, mixed> $document
     *
     * @throws \InvalidArgumentException If the document is not valid
     *
     * @internal
     */
    public function withRemote(array $document): self
    {
        $config = clone $this;

        if (isset($document['mode'])) {
            $config->mode = self::parseMode($document['mode']);
            // The server's default mode replaces the local modes by category unless the server sets them too.
            $config->categories = [];
        }

        $config->categories = self::parseCategories($document['categories'] ?? []) + $config->categories;
        $config->disabledRules = array_merge($this->disabledRules, self::strings($document['disabledRules'] ?? []));
        $config->allowlist = array_merge($this->allowlist, AllowEntry::createList($document['allowlist'] ?? []));

        if (\is_array($document['decoys'] ?? null)) {
            $config->decoys = Decoys::fromHashes($document['decoys']);
        }

        if (isset($document['ssrf'])) {
            $config->ssrfAlways = self::parseSsrf($document['ssrf']);
        }

        if (isset($document['maxBodyBytes'])) {
            $config->maxBodyBytes = self::int($document['maxBodyBytes'], 65536);
        }

        return $config;
    }

    public function getRuleMode(string $rule): string
    {
        if (\in_array($rule, $this->disabledRules, true)) {
            return Mode::OFF;
        }

        return $this->getCategoryMode(Rules::ALL[$rule][0]);
    }

    public function getCategoryMode(string $category): string
    {
        return $this->categories[$category] ?? $this->mode;
    }

    public function isOff(): bool
    {
        foreach (Category::ALL as $category) {
            if ($this->getCategoryMode($category) !== Mode::OFF && ($category !== Category::DECOY || !$this->decoys->isEmpty())) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether an allowlist entry exempts the whole request from inspection.
     *
     * @internal
     */
    public function skipsRequest(string $method, string $route, ?string $packedIp): bool
    {
        foreach ($this->allowlist as $entry) {
            if ($entry->coversWholeRequest() && $entry->matchesRequest($method, $route, $packedIp)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @internal
     */
    public function allows(string $rule, string $location, string $param, string $method, string $route, ?string $packedIp, bool $isSink): bool
    {
        foreach ($this->allowlist as $entry) {
            if ($entry->matchesRequest($method, $route, $packedIp) && $entry->matchesDetection($rule, $location, $param, $isSink)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @internal
     */
    public function getDecoys(): Decoys
    {
        return $this->decoys;
    }

    public function getMaxBodyBytes(): int
    {
        return $this->maxBodyBytes;
    }

    /**
     * @return string[]
     */
    public function getInspectHeaders(): array
    {
        return $this->inspectHeaders;
    }

    public function getClientIpHeader(): ?string
    {
        return $this->clientIpHeader;
    }

    public function checksEveryUrl(): bool
    {
        return $this->ssrfAlways;
    }

    /**
     * @return string[] Packed addresses
     *
     * @internal
     */
    public function resolveHost(string $host): array
    {
        if (!$this->resolveHosts) {
            return [];
        }

        if ($this->hostResolver === null) {
            return UrlAnalyzer::resolve($host);
        }

        return array_values(array_filter(array_map([HostClassifier::class, 'parseIp'], self::strings(($this->hostResolver)($host)))));
    }

    public function getReportsPerMinute(): int
    {
        return $this->reportsPerMinute;
    }

    public function getReportBurst(): int
    {
        return $this->reportBurst;
    }

    public function getDedupeWindow(): float
    {
        return $this->dedupeWindow;
    }

    public function getBlockStatus(): int
    {
        return $this->blockStatus;
    }

    public function getRemote(): ?RemoteConfig
    {
        return $this->remote;
    }

    public function getCacheDir(): ?string
    {
        return $this->cacheDir;
    }

    public function getHub(): ?HubInterface
    {
        return $this->hub;
    }

    /**
     * @return (callable(Detection): mixed)|null
     */
    public function getOnDetection(): ?callable
    {
        return $this->onDetection;
    }

    /**
     * @param mixed $mode
     */
    private static function parseMode($mode): string
    {
        $parsed = Mode::parse($mode);

        if ($parsed === null) {
            throw new \InvalidArgumentException('The mode must be one of "off", "monitor" and "block".');
        }

        return $parsed;
    }

    /**
     * @param mixed $categories
     *
     * @return array<string, string>
     */
    private static function parseCategories($categories): array
    {
        $modes = [];

        foreach (\is_array($categories) ? $categories : [] as $category => $mode) {
            if ($mode !== null) {
                $modes[(string) $category] = self::parseMode($mode);
            }
        }

        return $modes;
    }

    /**
     * @param mixed $policy
     */
    private static function parseSsrf($policy): bool
    {
        $policy = \is_string($policy) ? strtolower(trim($policy)) : $policy;

        if (!\in_array($policy, [null, '', 'tainted', 'always'], true)) {
            throw new \InvalidArgumentException('The SSRF policy must be "tainted" or "always".');
        }

        return $policy === 'always';
    }

    /**
     * @param mixed $value
     *
     * @return string[]
     */
    private static function strings($value): array
    {
        return \is_array($value) ? array_values(array_filter($value, 'is_string')) : [];
    }

    /**
     * @param mixed $value
     */
    private static function string($value): ?string
    {
        return \is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * @param mixed $value
     */
    private static function int($value, int $default): int
    {
        return is_numeric($value) && (int) $value !== 0 ? (int) $value : $default;
    }
}
