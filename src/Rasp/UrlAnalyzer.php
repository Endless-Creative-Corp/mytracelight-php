<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Finds the hosts an HTTP client may connect to for a URL. Clients disagree on malformed URLs, so there can be several.
 *
 * @internal
 */
final class UrlAnalyzer
{
    private const LOCAL_SCHEMES = ['file', 'php', 'phar', 'glob', 'expect', 'zip', 'gopher', 'dict', 'tftp', 'ldap', 'ldaps', 'rmi', 'netdoc', 'jar', 'ssh2.exec'];

    private const MAX_HOSTS = 4;

    private function __construct()
    {
    }

    /**
     * Returns the scheme of a URL that reads local files or speaks another protocol than HTTP, if it has one.
     */
    public static function findDangerousScheme(string $url): ?string
    {
        if (preg_match('~\A[\x00-\x20]*+([a-z][a-z0-9+.-]*+):~i', $url, $match) !== 1) {
            return null;
        }

        $scheme = strtolower($match[1]);

        return \in_array($scheme, self::LOCAL_SCHEMES, true) || strpos($scheme, 'compress.') === 0 ? $scheme : null;
    }

    /**
     * @return string[] The hosts as written, without port
     */
    public static function findHosts(string $url): array
    {
        $rest = preg_replace('~\A[\x00-\x20]*+(?:[a-z][a-z0-9+.-]*+:/++|//)?~i', '', $url) ?? $url;
        $hosts = [];

        // Some clients end the authority at a backslash, others only at a slash.
        foreach (['/?#\\', '/?#'] as $delimiters) {
            $parts = explode('@', substr($rest, 0, strcspn($rest, $delimiters)));
            $last = \count($parts) - 1;

            foreach ($parts as $i => $part) {
                // With several @, clients disagree on where the credentials end.
                if ($i > 0 || $last === 0) {
                    $hosts[] = Detector::stripPort(trim($part));
                }
            }
        }

        return \array_slice(array_values(array_unique(array_filter($hosts, static function (string $host): bool {
            return $host !== '';
        }))), 0, self::MAX_HOSTS);
    }

    /**
     * Returns the form of a host that is looked up: decoded, lowercase and in ASCII when the intl extension is available.
     */
    public static function canonicalize(string $host): string
    {
        $host = strtr(Normalizer::normalize($host), ["\u{3002}" => '.', "\u{FF61}" => '.']);

        if (\function_exists('idn_to_ascii') && preg_match('~[\x80-\xFF]~', $host) === 1) {
            $ascii = idn_to_ascii($host, \IDNA_DEFAULT, \INTL_IDNA_VARIANT_UTS46);

            return \is_string($ascii) ? $ascii : $host;
        }

        return $host;
    }

    /**
     * @return string[] Packed addresses
     */
    public static function resolve(string $host): array
    {
        $addresses = gethostbynamel($host);
        $addresses = $addresses === false ? [] : $addresses;
        $records = @dns_get_record($host, \DNS_AAAA);

        foreach ($records === false ? [] : $records as $record) {
            if (isset($record['ipv6']) && \is_string($record['ipv6'])) {
                $addresses[] = $record['ipv6'];
            }
        }

        return array_values(array_filter(array_map([HostClassifier::class, 'parseIp'], $addresses)));
    }
}
