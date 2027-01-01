<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp\Store;

/**
 * @internal
 */
final class ApcuStore implements StoreInterface
{
    private const PREFIX = 'mytracelight.rasp.';

    private const LOCK_TTL = 2;

    private const LOCK_ATTEMPTS = 5;

    public static function isAvailable(): bool
    {
        return \function_exists('apcu_enabled') && apcu_enabled();
    }

    /**
     * {@inheritdoc}
     */
    public function read(string $key): ?array
    {
        $json = apcu_fetch(self::PREFIX . $key);
        $document = \is_string($json) ? json_decode($json, true) : null;

        return \is_array($document) ? $document : null;
    }

    /**
     * {@inheritdoc}
     */
    public function update(string $key, callable $update): bool
    {
        $lock = self::PREFIX . $key . '.lock';

        for ($i = 0; !apcu_add($lock, 1, self::LOCK_TTL); ++$i) {
            if ($i === self::LOCK_ATTEMPTS) {
                return false;
            }

            usleep(1000);
        }

        try {
            $document = $update($this->read($key) ?? []);

            if ($document === null) {
                return true;
            }

            $json = json_encode($document);

            return $json !== false && apcu_store(self::PREFIX . $key, $json) === true;
        } finally {
            apcu_delete($lock);
        }
    }

    /**
     * {@inheritdoc}
     */
    public function isShared(): bool
    {
        return true;
    }
}
