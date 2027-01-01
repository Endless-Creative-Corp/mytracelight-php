<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Cleans paths without touching the file system.
 *
 * @internal
 */
final class PathCleaner
{
    private function __construct()
    {
    }

    /**
     * Whether a path, joined to any base directory, leaves it.
     */
    public static function leavesBase(string $path): bool
    {
        if (\PHP_OS_FAMILY === 'Windows' && preg_match('~\A[a-z]:~i', $path) === 1) {
            return true;
        }

        $depth = 0;

        foreach (self::split($path) as $segment) {
            $depth += $segment === '..' ? -1 : 1;

            if ($depth < 0) {
                return true;
            }
        }

        return false;
    }

    public static function clean(string $path, ?string $base): string
    {
        if ($base === null && preg_match('~\A[a-z][a-z0-9+.-]++://~i', $path) === 1) {
            return $path;
        }

        $full = $base === null ? $path : $base . '/' . $path;
        $root = self::findRoot($full);
        $segments = [];

        foreach (self::split(substr($full, \strlen($root))) as $segment) {
            if ($segment !== '..') {
                $segments[] = $segment;
            } elseif ($segments !== [] && end($segments) !== '..') {
                array_pop($segments);
            } elseif ($root === '') {
                $segments[] = $segment;
            }
        }

        $result = $root . implode('/', $segments);

        return $result === '' ? '.' : $result;
    }

    private static function findRoot(string $path): string
    {
        $pattern = \PHP_OS_FAMILY === 'Windows' ? '~\A(?:[a-z]:)?[/\\\\]*~i' : '~\A/?~';

        return preg_match($pattern, $path, $match) === 1 ? $match[0] : '';
    }

    /**
     * @return string[] The segments without the empty ones and "."
     */
    private static function split(string $path): array
    {
        $path = \PHP_OS_FAMILY === 'Windows' ? strtr($path, '\\', '/') : $path;

        return array_filter(explode('/', $path), static function (string $segment): bool {
            return $segment !== '' && $segment !== '.';
        });
    }
}
