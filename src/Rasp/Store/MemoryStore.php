<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp\Store;

/**
 * @internal
 */
final class MemoryStore implements StoreInterface
{
    /**
     * @var array<string, array<array-key, mixed>>
     */
    private $documents = [];

    /**
     * {@inheritdoc}
     */
    public function read(string $key): ?array
    {
        return $this->documents[$key] ?? null;
    }

    /**
     * {@inheritdoc}
     */
    public function update(string $key, callable $update): bool
    {
        $document = $update($this->documents[$key] ?? []);

        if ($document !== null) {
            $this->documents[$key] = $document;
        }

        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function isShared(): bool
    {
        return false;
    }
}
