<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Tells internal and cloud metadata hosts from public ones. Addresses are handled in their packed form.
 *
 * @internal
 */
final class HostClassifier
{
    public const PUBLIC_HOST = 0;

    public const INTERNAL = 1;

    public const METADATA = 2;

    private const METADATA_NAMES = ['metadata.google.internal', 'metadata', 'instance-data', 'instance-data.ec2.internal'];

    private const LOCAL_NAMES = ['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback'];

    private const METADATA_IPS = ['169.254.169.254', '169.254.170.2', '100.100.100.200', 'fd00:ec2::254'];

    private const INTERNAL_NETWORKS = [
        ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
        ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 24],
        ['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10],
    ];

    private function __construct()
    {
    }

    /**
     * @return self::PUBLIC_HOST|self::INTERNAL|self::METADATA
     */
    public static function classify(string $host): int
    {
        $host = strtolower($host);

        if (substr($host, -1) === '.') {
            $host = (string) substr($host, 0, -1);
        }

        if (\in_array($host, self::METADATA_NAMES, true)) {
            return self::METADATA;
        }

        if (\in_array($host, self::LOCAL_NAMES, true) || preg_match('~\.(?:localhost|internal|local)\z~', $host) === 1) {
            return self::INTERNAL;
        }

        $ip = self::parseHostIp($host);

        return $ip === null ? self::PUBLIC_HOST : self::classifyIp($ip);
    }

    /**
     * @return self::PUBLIC_HOST|self::INTERNAL|self::METADATA
     */
    public static function classifyIp(string $packedIp): int
    {
        $packedIp = self::unmap($packedIp);

        foreach (self::METADATA_IPS as $metadataIp) {
            if ($packedIp === inet_pton($metadataIp)) {
                return self::METADATA;
            }
        }

        // NAT64 addresses reach the IPv4 address they embed.
        if (\strlen($packedIp) === 16 && strncmp($packedIp, "\x00\x64\xFF\x9B\0\0\0\0\0\0\0\0", 12) === 0) {
            $packedIp = substr($packedIp, 12);
        }

        // Interface-local and link-local multicast.
        if (\strlen($packedIp) === 16 && $packedIp[0] === "\xFF" && \in_array(\ord($packedIp[1]) & 0x0F, [1, 2], true)) {
            return self::INTERNAL;
        }

        foreach (self::INTERNAL_NETWORKS as [$network, $bits]) {
            if (self::isInNetwork($packedIp, (string) inet_pton($network), $bits)) {
                return self::INTERNAL;
            }
        }

        return self::PUBLIC_HOST;
    }

    /**
     * Parses a plain IPv4 or IPv6 address into its packed form.
     */
    public static function parseIp(string $ip): ?string
    {
        if (filter_var($ip, \FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packedIp = inet_pton($ip);

        return $packedIp === false ? null : self::unmap($packedIp);
    }

    public static function isInNetwork(string $packedIp, string $packedNetwork, int $bits): bool
    {
        if (\strlen($packedIp) !== \strlen($packedNetwork) || $bits < 0 || $bits > 8 * \strlen($packedIp)) {
            return false;
        }

        $bytes = intdiv($bits, 8);

        if (strncmp($packedIp, $packedNetwork, $bytes) !== 0) {
            return false;
        }

        $mask = 0xFF << (8 - $bits % 8) & 0xFF;

        return $bits % 8 === 0 || (\ord($packedIp[$bytes]) & $mask) === (\ord($packedNetwork[$bytes]) & $mask);
    }

    private static function unmap(string $packedIp): string
    {
        return \strlen($packedIp) === 16 && strncmp($packedIp, "\0\0\0\0\0\0\0\0\0\0\xFF\xFF", 12) === 0 ? substr($packedIp, 12) : $packedIp;
    }

    /**
     * Parses an IP literal, including the IPv4 forms only inet_aton() accepts: 2130706433, 0x7f000001, 0177.0.0.1, 127.1.
     */
    private static function parseHostIp(string $host): ?string
    {
        $host = trim($host, '[]');

        if (strpos($host, ':') !== false) {
            return self::parseIp(explode('%', $host, 2)[0]);
        }

        if ($host === '' || \strlen($host) > 64 || strspn($host, '0123456789abcdefx.') !== \strlen($host)) {
            return null;
        }

        $parts = explode('.', $host);
        $last = \count($parts) - 1;

        if ($last > 3) {
            return null;
        }

        $address = 0;

        foreach ($parts as $i => $part) {
            $value = self::parseIpv4Part($part);

            // The last part fills all the remaining bytes.
            if ($value === null || $value >= ($i === $last ? 2 ** (8 * (4 - $last)) : 256)) {
                return null;
            }

            $address |= $i === $last ? $value : $value << (8 * (3 - $i));
        }

        return pack('N', $address);
    }

    private static function parseIpv4Part(string $part): ?int
    {
        if (preg_match('~\A(?:0x([0-9a-f]{1,8})|(0[0-7]{0,11})|([1-9][0-9]{0,11}))\z~', $part, $match) !== 1) {
            return null;
        }

        if (isset($match[3])) {
            return (int) $match[3];
        }

        return (int) (isset($match[2]) ? octdec($match[2]) : hexdec($match[1]));
    }
}
