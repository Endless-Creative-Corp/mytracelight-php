--TEST--
Test that requiring a broken class (with a parser error) will not explode during serialization
--FILE--
<?php

declare(strict_types=1);

namespace MyTraceLight\Tests;

use MyTraceLight\Options;
use MyTraceLight\Serializer\Serializer;
use MyTraceLight\Tests\Fixtures\code\BrokenClass;

$vendor = __DIR__;

while (!file_exists($vendor . '/vendor')) {
    $vendor = dirname($vendor);
}

require $vendor . '/vendor/autoload.php';

error_reporting(E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);

// issue present itself in backtrace serialization, see:
// - https://github.com/enrichoalkalas01/mytracelight-php/pull/818
// - https://github.com/enrichoalkalas01/mytracelight-symfony/issues/63#issuecomment-493046411
function testSerialization($value) {
    $serializer = new Serializer(new Options());

    echo json_encode($serializer->serialize($value));
}

testSerialization(BrokenClass::class . '::brokenMethod');
echo PHP_EOL;
testSerialization([BrokenClass::class, 'brokenMethod']);

?>
--EXPECT--
"MyTraceLight\\Tests\\Fixtures\\code\\BrokenClass::brokenMethod"
["MyTraceLight\\Tests\\Fixtures\\code\\BrokenClass","brokenMethod"]
