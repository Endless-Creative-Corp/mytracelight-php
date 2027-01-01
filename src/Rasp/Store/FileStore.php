<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp\Store;

/**
 * Keeps JSON files in a private directory. In a shared temp directory another user could otherwise plant a file that
 * turns protection off, so a directory that someone else owns or can write to is refused.
 *
 * @internal
 */
final class FileStore implements StoreInterface
{
    private const LOCK_ATTEMPTS = 5;

    private const MAX_FILE_SIZE = 2097152;

    /**
     * @var string
     */
    private $directory;

    private function __construct(string $directory)
    {
        $this->directory = $directory;
    }

    /**
     * @param string|null $parent Defaults to the temp directory of the system
     */
    public static function create(?string $parent = null): ?self
    {
        $parent = rtrim($parent ?? sys_get_temp_dir(), '/\\');

        if (\PHP_OS_FAMILY === 'Windows') {
            // The temp directory belongs to the user, and file modes do not apply.
            $directory = $parent . '/mytracelight-rasp';

            return is_dir($directory) || @mkdir($directory, 0700, true) || is_dir($directory) ? new self($directory) : null;
        }

        $user = self::getUserId($parent);

        if ($user === null) {
            return null;
        }

        $directory = $parent . '/mytracelight-rasp-' . $user;

        if (!file_exists($directory)) {
            @mkdir($directory, 0700, true);
        }

        clearstatcache(true, $directory);

        // lstat() does not follow a symbolic link, whose mode is not the one of a directory.
        $stat = @lstat($directory);

        if ($stat === false || ($stat['mode'] & 0170000) !== 0040000 || $stat['uid'] !== $user || ($stat['mode'] & 0022) !== 0) {
            return null;
        }

        return new self($directory);
    }

    /**
     * {@inheritdoc}
     */
    public function read(string $key): ?array
    {
        $json = @file_get_contents($this->getPath($key), false, null, 0, self::MAX_FILE_SIZE);
        $document = \is_string($json) ? json_decode($json, true) : null;

        return \is_array($document) ? $document : null;
    }

    /**
     * {@inheritdoc}
     */
    public function update(string $key, callable $update): bool
    {
        $lock = @fopen($this->directory . '/' . $key . '.lock', 'c');

        if ($lock === false) {
            return false;
        }

        try {
            for ($i = 0; !flock($lock, \LOCK_EX | \LOCK_NB); ++$i) {
                if ($i === self::LOCK_ATTEMPTS) {
                    return false;
                }

                usleep(1000);
            }

            $document = $update($this->read($key) ?? []);

            return $document === null || $this->write($key, $document);
        } finally {
            fclose($lock);
        }
    }

    /**
     * {@inheritdoc}
     */
    public function isShared(): bool
    {
        return true;
    }

    /**
     * @param array<array-key, mixed> $document
     */
    private function write(string $key, array $document): bool
    {
        $json = json_encode($document);
        // tempnam() creates the file with mode 0600.
        $temporary = $json === false ? false : @tempnam($this->directory, 'tmp');

        if ($json === false || $temporary === false) {
            return false;
        }

        if (@file_put_contents($temporary, $json) === \strlen($json) && @rename($temporary, $this->getPath($key))) {
            return true;
        }

        @unlink($temporary);

        return false;
    }

    private function getPath(string $key): string
    {
        return $this->directory . '/' . $key . '.json';
    }

    private static function getUserId(string $parent): ?int
    {
        if (\function_exists('posix_geteuid')) {
            return posix_geteuid();
        }

        $probe = @tempnam($parent, 'tmp');

        if ($probe === false) {
            return null;
        }

        $user = @fileowner($probe);
        @unlink($probe);

        return $user === false ? null : $user;
    }
}
