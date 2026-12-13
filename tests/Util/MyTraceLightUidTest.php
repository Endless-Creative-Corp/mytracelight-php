<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Util;

use PHPUnit\Framework\TestCase;
use MyTraceLight\Util\MyTraceLightUid;

final class MyTraceLightUidTest extends TestCase
{
    public function testGenerate(): void
    {
        $result = MyTraceLightUid::generate();
        $pattern = '/^[0-9a-f]{8}[0-9a-f]{4}4[0-9a-f]{3}[89ab][0-9a-f]{3}[0-9a-f]{12}$/';
        $match = (bool) preg_match($pattern, $result);
        $this->assertTrue($match);
    }
}
