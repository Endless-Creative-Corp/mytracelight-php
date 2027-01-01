<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Paths and credentials that no legitimate client uses. Only their hashes are kept: a DSN is public, so anyone can read
 * the settings of a project.
 *
 * @internal
 */
final class Decoys
{
    private const MAX_ENTRIES = 500;

    private const MIN_VALUE_LENGTH = 16;

    private const MAX_VALUE_LENGTH = 256;

    /**
     * @var array<string, true>
     */
    private $paths;

    /**
     * @var array<string, true>
     */
    private $values;

    /**
     * @param array<string, true> $paths
     * @param array<string, true> $values
     */
    private function __construct(array $paths, array $values)
    {
        $this->paths = $paths;
        $this->values = $values;
    }

    /**
     * @param mixed $decoys Lists of plain "paths" and "values"
     */
    public static function fromPlain($decoys): self
    {
        $decoys = \is_array($decoys) ? $decoys : [];

        return new self(
            self::createSet($decoys['paths'] ?? null, static function (string $path): ?string {
                return trim($path) === '' ? null : self::hashPath($path);
            }),
            self::createSet($decoys['values'] ?? null, static function (string $value): ?string {
                return self::hashValue($value);
            })
        );
    }

    /**
     * @param array<array-key, mixed> $decoys Lists of hashed "paths" and "values"
     */
    public static function fromHashes(array $decoys): self
    {
        $parse = static function (string $hash): ?string {
            return \strlen($hash) === 64 && ctype_xdigit($hash) ? strtolower($hash) : null;
        };

        return new self(self::createSet($decoys['paths'] ?? null, $parse), self::createSet($decoys['values'] ?? null, $parse));
    }

    public function isEmpty(): bool
    {
        return $this->paths === [] && $this->values === [];
    }

    public function hasValues(): bool
    {
        return $this->values !== [];
    }

    /**
     * Looks up a request path as sent and percent-decoded once, which is how applications route it.
     */
    public function containsPath(string $path): bool
    {
        return $this->paths !== []
            && (isset($this->paths[self::hashPath($path)]) || isset($this->paths[self::hashPath(rawurldecode($path))]));
    }

    public function containsValue(string $value): bool
    {
        $hash = self::hashValue($value);

        return $hash !== null && isset($this->values[$hash]);
    }

    /**
     * Whether a value has the length of a credential.
     */
    public static function isCandidate(string $value): bool
    {
        $length = \strlen(trim($value));

        return $length >= self::MIN_VALUE_LENGTH && $length <= self::MAX_VALUE_LENGTH;
    }

    private static function hashPath(string $path): string
    {
        $path = rtrim(strtr(trim($path), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'), '/');

        return hash('sha256', $path === '' ? '/' : $path);
    }

    private static function hashValue(string $value): ?string
    {
        return self::isCandidate($value) ? hash('sha256', trim($value)) : null;
    }

    /**
     * @param mixed                     $entries
     * @param callable(string): ?string $hash
     *
     * @return array<string, true>
     */
    private static function createSet($entries, callable $hash): array
    {
        $set = [];

        foreach (\is_array($entries) ? $entries : [] as $entry) {
            $key = \is_string($entry) ? $hash($entry) : null;

            if ($key !== null) {
                $set[$key] = true;
            }

            if (\count($set) >= self::MAX_ENTRIES) {
                break;
            }
        }

        return $set;
    }
}
