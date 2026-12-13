<?php

declare(strict_types=1);

namespace MyTraceLight\Integration;

use MyTraceLight\ErrorHandler;
use MyTraceLight\MyTraceLightSdk;

/**
 * This integration hooks into the global error handlers and emits events to
 * MyTraceLight.
 */
final class ExceptionListenerIntegration extends AbstractErrorListenerIntegration
{
    /**
     * {@inheritdoc}
     */
    public function setupOnce(): void
    {
        $errorHandler = ErrorHandler::registerOnceExceptionHandler();
        $errorHandler->addExceptionHandlerListener(static function (\Throwable $exception): void {
            $currentHub = MyTraceLightSdk::getCurrentHub();
            $integration = $currentHub->getIntegration(self::class);

            // The client bound to the current hub, if any, could not have this
            // integration enabled. If this is the case, bail out
            if ($integration === null) {
                return;
            }

            $integration->captureException($currentHub, $exception);
        });
    }
}
