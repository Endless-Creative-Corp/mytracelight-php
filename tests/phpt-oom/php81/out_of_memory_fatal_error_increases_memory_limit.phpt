--TEST--
Test that when handling a out of memory error the memory limit is increased with 5 MiB and the event is serialized and ready to be sent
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
        $serialized = $this->payloadSerializer->serialize($event);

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

echo 'Before OOM memory limit: ' . \ini_get('memory_limit');

register_shutdown_function(function () {
    echo 'After OOM memory limit: ' . \ini_get('memory_limit');
});

$array = [];
for ($i = 0; $i < 100000000; ++$i) {
    $array[] = 'mytracelight';
}
--EXPECTF--
Before OOM memory limit: 67108864
Fatal error: Allowed memory size of %d bytes exhausted (tried to allocate %d bytes) in %s on line %d%A
