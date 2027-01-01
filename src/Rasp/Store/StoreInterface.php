<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp\Store;

/**
 * Keeps small documents between requests.
 *
 * @internal
 */
interface StoreInterface
{
    /**
     * @return array<array-key, mixed>|null
     */
    public function read(string $key): ?array;

    /**
     * Replaces a document under a lock. It never waits long: when the lock is taken or the write fails, it returns false.
     *
     * @param callable(array<array-key, mixed>): (array<array-key, mixed>|null) $update Returns null to keep the document
     */
    public function update(string $key, callable $update): bool;

    /**
     * Whether other requests see the documents.
     */
    public function isShared(): bool;
}
