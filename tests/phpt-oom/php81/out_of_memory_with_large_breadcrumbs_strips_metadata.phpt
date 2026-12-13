--TEST--
Test that when handling an OOM error with large breadcrumbs, breadcrumb metadata is stripped to prevent secondary OOM during serialization
--SKIPIF--
<?php
if (PHP_VERSION_ID >= 80200) {
    die('skip - only works for PHP 8.1 and below');
}

// Some builds of PHP 8.1 and below no longer run the shutdown functions after an
// out of memory error, so the output after the fatal error is not asserted
--INI--
memory_limit=67108864
--FILE--
<?php

declare(strict_types=1);

namespace MyTraceLight\Tests;

use MyTraceLight\Breadcrumb;
use MyTraceLight\ClientBuilder;
use MyTraceLight\Event;
use MyTraceLight\Options;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Serializer\PayloadSerializer;
use MyTraceLight\Serializer\PayloadSerializerInterface;
use MyTraceLight\Transport\Result;
use MyTraceLight\Transport\ResultStatus;
use MyTraceLight\Transport\TransportInterface;

error_reporting(E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);

$vendor = __DIR__;

while (!file_exists($vendor . '/vendor')) {
    $vendor = \dirname($vendor);
}

require $vendor . '/vendor/autoload.php';

$options = new Options([
    'dsn' => 'http://public@example.com/mytracelight/1',
]);

$transport = new class(new PayloadSerializer($options)) implements TransportInterface {
    private $payloadSerializer;

    public function __construct(PayloadSerializerInterface $payloadSerializer)
    {
        $this->payloadSerializer = $payloadSerializer;
    }

    public function send(Event $event): Result
    {
        $breadcrumbs = $event->getBreadcrumbs();
        echo 'Breadcrumb count: ' . \count($breadcrumbs) . \PHP_EOL;

        if (\count($breadcrumbs) > 0) {
            $firstBreadcrumb = $breadcrumbs[0];
            echo 'First breadcrumb category: ' . $firstBreadcrumb->getCategory() . \PHP_EOL;
            echo 'First breadcrumb has metadata: ' . (empty($firstBreadcrumb->getMetadata()) ? 'no' : 'yes') . \PHP_EOL;
        }

        $this->payloadSerializer->serialize($event);

        echo 'Transport called' . \PHP_EOL;

        return new Result(ResultStatus::success());
    }

    public function close(?int $timeout = null): Result
    {
        return new Result(ResultStatus::success());
    }
};

$options->setTransport($transport);

$client = (new ClientBuilder($options))->getClient();

MyTraceLightSdk::init()->bindClient($client);

// Add 100 breadcrumbs with ~100KB metadata each to simulate the real-world scenario
$hub = MyTraceLightSdk::getCurrentHub();
$hub->configureScope(function (\MyTraceLight\State\Scope $scope): void {
    for ($i = 0; $i < 100; ++$i) {
        $scope->addBreadcrumb(new Breadcrumb(
            Breadcrumb::LEVEL_INFO,
            Breadcrumb::TYPE_DEFAULT,
            'db.query',
            'SELECT * FROM large_table WHERE id = ?',
            ['bindings' => str_repeat('x', 100 * 1024)]
        ));
    }
});

// Trigger OOM - the remaining memory after breadcrumbs is limited
$array = [];
for ($i = 0; $i < 100000000; ++$i) {
    $array[] = 'mytracelight';
}
--EXPECTF--
Fatal error: Allowed memory size of %d bytes exhausted (tried to allocate %d bytes) in %s on line %d%A
