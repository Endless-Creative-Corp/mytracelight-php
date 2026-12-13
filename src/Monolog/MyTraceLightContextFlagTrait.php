<?php

declare(strict_types=1);

namespace MyTraceLight\Monolog;

use Monolog\LogRecord;

/**
 * Allows a single log record to opt out of being reported as a MyTraceLight issue
 * by setting the `mytracelight_ignore` key of its context to `true`, e.g.:
 *
 *     $logger->warning('Invalid CSV row', ['mytracelight_ignore' => true]);
 *
 * The record is still handled by every other handler (including the
 * {@see BreadcrumbHandler} and the {@see LogsHandler}), so it remains
 * available as context should another record trigger an issue.
 *
 * @internal
 */
trait MyTraceLightContextFlagTrait
{
    /**
     * @param array<string, mixed>|LogRecord $record
     */
    private static function isMyTraceLightIssueDisabled($record): bool
    {
        if ($record instanceof LogRecord) {
            return ($record->context['mytracelight_ignore'] ?? null) === true;
        }

        if (isset($record['context']) && \is_array($record['context'])) {
            return ($record['context']['mytracelight_ignore'] ?? null) === true;
        }

        return false;
    }
}
