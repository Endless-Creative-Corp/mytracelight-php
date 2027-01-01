<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Rasp;

use MyTraceLight\Rasp\Store\ApcuStore;
use MyTraceLight\Rasp\Store\FileStore;
use MyTraceLight\Rasp\Store\MemoryStore;
use MyTraceLight\Rasp\Store\StoreInterface;

final class StoreTest extends RaspTestCase
{
    /**
     * @dataProvider storeProvider
     */
    public function testUpdate(string $class): void
    {
        $store = $this->createStore($class);
        $key = 'test-' . bin2hex(random_bytes(6));

        $this->assertNull($store->read($key));

        for ($i = 0; $i < 3; ++$i) {
            $this->assertTrue($store->update($key, static function (array $document): array {
                return ['n' => 1 + ($document['n'] ?? 0)];
            }));
        }

        $this->assertSame(['n' => 3], $store->read($key));
        $this->assertTrue($store->update($key, static function (): ?array {
            return null;
        }));
        $this->assertSame(['n' => 3], $store->read($key));
    }

    public static function storeProvider(): array
    {
        return [[ApcuStore::class], [FileStore::class], [MemoryStore::class]];
    }

    public function testBrokenFileIsIgnored(): void
    {
        $store = $this->createStore(FileStore::class);
        $store->update('k', static function (): array {
            return ['a' => 1];
        });
        file_put_contents(glob($this->cacheDir . '/*/k.json')[0], '{"a":');

        $this->assertNull($store->read('k'));
    }

    public function testUpdateDoesNotWaitForTheLock(): void
    {
        $store = $this->createStore(FileStore::class);
        $inner = null;
        $store->update('k', static function () use ($store, &$inner): array {
            $inner = $store->update('k', static function (): array {
                return [];
            });

            return ['a' => 1];
        });

        $this->assertFalse($inner);
        $this->assertSame(['a' => 1], $store->read('k'));
    }

    public function testDirectoryIsPrivate(): void
    {
        if (\PHP_OS_FAMILY === 'Windows') {
            $this->markTestSkipped('File modes do not apply on Windows.');
        }

        $this->createStore(FileStore::class)->update('k', static function (): array {
            return ['a' => 1];
        });
        $directory = glob($this->cacheDir . '/*')[0];
        $this->assertSame(0700, fileperms($directory) & 0777);
        $this->assertSame(0600, fileperms($directory . '/k.json') & 0777);

        chmod($directory, 0777);
        $this->assertNull(FileStore::create($this->cacheDir));

        rename($directory, $directory . '.moved');
        symlink($directory . '.moved', $directory);
        $this->assertNull(FileStore::create($this->cacheDir));
        unlink($directory);
    }

    private function createStore(string $class): StoreInterface
    {
        if ($class === ApcuStore::class && !ApcuStore::isAvailable()) {
            $this->markTestSkipped('APCu is not enabled.');
        }

        $store = $class === FileStore::class ? FileStore::create($this->cacheDir) : new $class();
        $this->assertInstanceOf(StoreInterface::class, $store);

        return $store;
    }
}
