<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Serializer;

final class SerializerTestReadonlyObject
{
    public function __construct(public readonly string $unit)
    {
    }
}
