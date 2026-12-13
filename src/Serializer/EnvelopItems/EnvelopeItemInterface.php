<?php

declare(strict_types=1);

namespace MyTraceLight\Serializer\EnvelopItems;

use MyTraceLight\Event;

/**
 * @internal
 */
interface EnvelopeItemInterface
{
    public static function toEnvelopeItem(Event $event): ?string;
}
