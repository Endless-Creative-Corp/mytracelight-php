<?php

namespace MyTraceLight\Tests\Fixtures\code;

class BrokenClass
{
    public function brokenMethod()
    {
        echo Class();
    }
}
