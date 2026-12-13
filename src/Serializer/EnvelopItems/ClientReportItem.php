<?php

declare(strict_types=1);

namespace MyTraceLight\Serializer\EnvelopItems;

use MyTraceLight\ClientReport\DiscardedEvent;
use MyTraceLight\Event;
use MyTraceLight\Util\JSON;

class ClientReportItem implements EnvelopeItemInterface
{
    public static function toEnvelopeItem(Event $event): ?string
    {
        $reports = $event->getClientReports();

        $headers = ['type' => 'client_report'];
        $body = [
            'timestamp' => $event->getTimestamp(),
            'discarded_events' => array_map(static function (DiscardedEvent $report) {
                return [
                    'category' => $report->getCategory(),
                    'reason' => $report->getReason(),
                    'quantity' => $report->getQuantity(),
                ];
            }, $reports),
        ];

        return \sprintf("%s\n%s", JSON::encode($headers), JSON::encode($body));
    }
}
