<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

use MyTraceLight\Dsn;
use MyTraceLight\Options;
use MyTraceLight\Rasp\Store\StoreInterface;

/**
 * Reads the runtime protection settings of a project from MyTraceLight and caches them between requests.
 */
final class RemoteConfig
{
    private const MAX_RESPONSE_SIZE = 1048576;

    private const MAX_BACKOFF = 900;

    /**
     * Seconds for which a process that fetches keeps the others from doing the same.
     */
    private const CLAIM = 30;

    /**
     * @var string
     */
    private $organization;

    /**
     * @var string
     */
    private $project;

    /**
     * @var string|null
     */
    private $dsn;

    /**
     * @var int
     */
    private $interval;

    /**
     * @var float
     */
    private $timeout;

    /**
     * @param string      $organization Slug of the organization
     * @param string      $project      Slug or numeric id of the project
     * @param string|null $dsn          Defaults to the DSN of the current client
     * @param int         $interval     Seconds between two requests
     * @param float       $timeout      Seconds after which a request is given up
     */
    public function __construct(string $organization, string $project, ?string $dsn = null, int $interval = 60, float $timeout = 1.0)
    {
        $this->organization = $organization;
        $this->project = $project;
        $this->dsn = $dsn;
        $this->interval = max(1, $interval);
        $this->timeout = max(0.05, $timeout);
    }

    /**
     * @param array<array-key, mixed> $options org, project, dsn, interval and timeout
     *
     * @internal
     */
    public static function fromOptions(array $options): ?self
    {
        $organization = $options['org'] ?? null;
        $project = $options['project'] ?? null;
        $dsn = $options['dsn'] ?? null;
        $interval = $options['interval'] ?? null;
        $timeout = $options['timeout'] ?? null;

        if ((!\is_string($organization) && !\is_int($organization)) || (!\is_string($project) && !\is_int($project)) || $organization === '' || $project === '') {
            return null;
        }

        return new self(
            (string) $organization,
            (string) $project,
            \is_string($dsn) && $dsn !== '' ? $dsn : null,
            is_numeric($interval) ? (int) $interval : 60,
            is_numeric($timeout) ? (float) $timeout : 1.0
        );
    }

    public function getInterval(): int
    {
        return $this->interval;
    }

    /**
     * Returns the last settings received, whatever their age.
     *
     * @return array<array-key, mixed>|null
     *
     * @internal
     */
    public function load(StoreInterface $store, ?Options $options): ?array
    {
        $dsn = $this->findDsn($options);
        $document = $dsn === null ? null : ($store->read($this->getStoreKey($dsn))['document'] ?? null);

        return \is_array($document) ? $document : null;
    }

    /**
     * Whether the settings should be requested again.
     *
     * @internal
     */
    public function isDue(StoreInterface $store, ?Options $options, float $now): bool
    {
        $dsn = $this->findDsn($options);

        return $dsn !== null && $this->isEntryDue($store->read($this->getStoreKey($dsn)) ?? [], $now);
    }

    /**
     * Requests the settings when they are due and no other process is doing it. After a failure the last settings stay
     * and the next attempt is delayed, so that an unreachable server does not slow the application down.
     *
     * @return bool Whether new settings were stored
     *
     * @internal
     */
    public function refresh(StoreInterface $store, ?Options $options, float $now): bool
    {
        $dsn = $this->findDsn($options);

        if ($dsn === null) {
            return false;
        }

        $key = $this->getStoreKey($dsn);
        $isClaimed = false;
        $isStored = $store->update($key, function (array $entry) use ($now, &$isClaimed): ?array {
            if (!$this->isEntryDue($entry, $now)) {
                return null;
            }

            $isClaimed = true;

            return ['next' => $now + self::CLAIM] + $entry;
        });

        if (!$isClaimed || !$isStored) {
            return false;
        }

        $document = $this->fetch($dsn, $options);

        $isStored = $store->update($key, function (array $entry) use ($document, $now): array {
            if ($document !== null) {
                return ['next' => $now + $this->interval, 'failures' => 0, 'document' => $document];
            }

            $failures = 1 + (\is_int($entry['failures'] ?? null) ? $entry['failures'] : 0);
            $delay = min(max(self::MAX_BACKOFF, $this->interval), $this->interval * 2 ** min($failures - 1, 10));

            return ['next' => $now + $delay, 'failures' => $failures] + $entry;
        });

        return $isStored && $document !== null;
    }

    /**
     * @param array<array-key, mixed> $entry
     */
    private function isEntryDue(array $entry, float $now): bool
    {
        $next = $entry['next'] ?? null;

        // A time further away than any delay comes from a clock that was set back.
        return !is_numeric($next) || $now >= $next || $next > $now + max(self::MAX_BACKOFF, $this->interval);
    }

    private function findDsn(?Options $options): ?Dsn
    {
        if ($this->dsn === null) {
            return $options === null ? null : $options->getDsn();
        }

        try {
            return Dsn::createFromString($this->dsn);
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    private function getStoreKey(Dsn $dsn): string
    {
        return 'config-' . substr(hash('sha256', $dsn . "\0" . $this->organization . "\0" . $this->project), 0, 32);
    }

    private function getUrl(Dsn $dsn): string
    {
        $url = $dsn->getScheme() . '://' . $dsn->getHost();

        if ($dsn->getPort() !== ($dsn->getScheme() === 'http' ? 80 : 443)) {
            $url .= ':' . $dsn->getPort();
        }

        return $url . $dsn->getPath() . '/api/0/projects/' . rawurlencode($this->organization) . '/' . rawurlencode($this->project) . '/rasp/config/';
    }

    /**
     * @return array<array-key, mixed>|null
     */
    private function fetch(Dsn $dsn, ?Options $options): ?array
    {
        $url = $this->getUrl($dsn);

        if (!\extension_loaded('curl') || $url === '') {
            return null;
        }

        $body = '';
        $timeout = (int) ($this->timeout * 1000);
        $curl = curl_init();

        curl_setopt_array($curl, [
            \CURLOPT_URL => $url,
            \CURLOPT_HTTPHEADER => ['Authorization: DSN ' . $dsn, 'Accept: application/json'],
            \CURLOPT_PROTOCOLS => \CURLPROTO_HTTP | \CURLPROTO_HTTPS,
            \CURLOPT_FOLLOWLOCATION => false,
            \CURLOPT_NOSIGNAL => true,
            \CURLOPT_TIMEOUT_MS => $timeout,
            \CURLOPT_CONNECTTIMEOUT_MS => $timeout,
            \CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body): int {
                $body .= $chunk;

                return \strlen($body) > self::MAX_RESPONSE_SIZE ? 0 : \strlen($chunk);
            },
        ] + self::getClientCurlOptions($options));

        $isOk = curl_exec($curl) === true && curl_getinfo($curl, \CURLINFO_HTTP_CODE) === 200;

        if (\PHP_MAJOR_VERSION < 8) {
            curl_close($curl);
        }

        if (!$isOk || strpos(ltrim($body), '{') !== 0) {
            return null;
        }

        $document = json_decode($body, true);

        if (!\is_array($document)) {
            return null;
        }

        try {
            (new Config())->withRemote($document);
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        return $document;
    }

    /**
     * Returns the proxy and TLS options events are sent with.
     *
     * @return array<int, mixed>
     */
    private static function getClientCurlOptions(?Options $options): array
    {
        $curlOptions = [];

        if ($options === null) {
            return $curlOptions;
        }

        if (!$options->getHttpSslVerifyPeer()) {
            $curlOptions[\CURLOPT_SSL_VERIFYPEER] = false;
        }

        if ($options->getHttpSslNativeCa() && \defined('CURLSSLOPT_NATIVE_CA')) {
            $curlOptions[\CURLOPT_SSL_OPTIONS] = \CURLSSLOPT_NATIVE_CA;
        }

        if ($options->getHttpProxy() !== null) {
            $curlOptions[\CURLOPT_PROXY] = $options->getHttpProxy();
            $curlOptions[\CURLOPT_HEADEROPT] = \CURLHEADER_SEPARATE;
        }

        if ($options->getHttpProxyAuthentication() !== null) {
            $curlOptions[\CURLOPT_PROXYUSERPWD] = $options->getHttpProxyAuthentication();
        }

        return $curlOptions;
    }
}
