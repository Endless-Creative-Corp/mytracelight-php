<?php

declare(strict_types=1);

namespace MyTraceLight\Integration;

use MyTraceLight\Options;

interface OptionAwareIntegrationInterface extends IntegrationInterface
{
    /**
     * Sets the options for the integration, is called before `setupOnce()`.
     */
    public function setOptions(Options $options): void;
}
