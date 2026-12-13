<?php

declare(strict_types=1);

namespace MyTraceLight\Tests;

use MyTraceLight\Event;
use MyTraceLight\Transport\Result;
use MyTraceLight\Transport\ResultStatus;
use MyTraceLight\Transport\TransportInterface;

/**
 * Transport used for testing that keeps all events in memory.
 */
class StubTransport implements TransportInterface
{
    /**
     * @var Event[]
     */
    public static $events = [];

    /**
     * @var self
     */
    private static $instance;

    public static function getInstance(): self
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    public function send(Event $event): Result
    {
        self::$events[] = $event;

        return new Result(ResultStatus::success(), $event);
    }

    public function close(?int $timeout = null): Result
    {
        return new Result(ResultStatus::success());
    }
}
