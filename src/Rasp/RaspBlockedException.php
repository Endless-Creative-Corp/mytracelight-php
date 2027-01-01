<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Thrown by the sink checks in block mode.
 */
final class RaspBlockedException extends \RuntimeException
{
    /**
     * @var Detection
     */
    private $detection;

    public function __construct(Detection $detection)
    {
        parent::__construct(\sprintf('RASP: %s call blocked by rule %s (request_id %s)', $detection->sink, $detection->rule, $detection->eventId));

        $this->detection = $detection;
    }

    public function getDetection(): Detection
    {
        return $this->detection;
    }

    /**
     * Finds the blocked sink call behind an exception, which may have been wrapped by a library.
     */
    public static function findIn(?\Throwable $exception): ?self
    {
        for (; $exception !== null; $exception = $exception->getPrevious()) {
            if ($exception instanceof self) {
                return $exception;
            }
        }

        return null;
    }
}
