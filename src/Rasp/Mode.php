<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * What happens when a rule fires.
 */
final class Mode
{
    /**
     * No detection.
     */
    public const OFF = 'off';

    /**
     * Report detections and let the request through.
     */
    public const MONITOR = 'monitor';

    /**
     * Report detections and reject the request or the sink call.
     */
    public const BLOCK = 'block';

    private function __construct()
    {
    }

    /**
     * Returns the mode with the given name, or null when there is none. An empty name is the default mode.
     *
     * @param mixed $mode
     */
    public static function parse($mode): ?string
    {
        if ($mode === null || $mode === false) {
            return self::MONITOR;
        }

        if (!\is_string($mode)) {
            return null;
        }

        switch (strtolower(trim($mode))) {
            case '':
            case 'monitor':
            case 'report':
                return self::MONITOR;
            case 'block':
                return self::BLOCK;
            case 'off':
            case 'disabled':
                return self::OFF;
        }

        return null;
    }
}
