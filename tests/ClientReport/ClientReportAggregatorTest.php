<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\ClientReport;

use PHPUnit\Framework\TestCase;
use MyTraceLight\Attachment\Attachment;
use MyTraceLight\Client;
use MyTraceLight\ClientReport\ClientReportAggregator;
use MyTraceLight\ClientReport\Reason;
use MyTraceLight\Event;
use MyTraceLight\Logs\Log;
use MyTraceLight\Logs\LogLevel;
use MyTraceLight\Metrics\Types\CounterMetric;
use MyTraceLight\Metrics\Types\DistributionMetric;
use MyTraceLight\Options;
use MyTraceLight\Profiling\Profile;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\State\Hub;
use MyTraceLight\Tests\StubLogger;
use MyTraceLight\Tests\StubTransport;
use MyTraceLight\Tracing\Span;
use MyTraceLight\Tracing\SpanId;
use MyTraceLight\Tracing\TraceId;
use MyTraceLight\Transport\DataCategory;
use MyTraceLight\Unit;

class ClientReportAggregatorTest extends TestCase
{
    use ClientReportAssertions;

    protected function setUp(): void
    {
        ini_set('zend.exception_ignore_args', '0');
        StubTransport::$events = [];
        StubLogger::$logs = [];
        MyTraceLightSdk::init()->bindClient(new Client(new Options([
            'logger' => StubLogger::getInstance(),
            'send_client_reports' => true,
        ]), StubTransport::getInstance()));
    }

    public function testAddClientReport(): void
    {
        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), 10);
        ClientReportAggregator::getInstance()->add(DataCategory::error(), Reason::beforeSend(), 10);
        ClientReportAggregator::getInstance()->flush();

        $this->assertCount(1, StubTransport::$events);
        $reports = StubTransport::$events[0]->getClientReports();
        $this->assertCount(2, $reports);

        $report = $reports[0];
        $this->assertSame(DataCategory::profile()->getValue(), $report->getCategory());
        $this->assertSame(Reason::eventProcessor()->getValue(), $report->getReason());
        $this->assertSame(10, $report->getQuantity());

        $report = $reports[1];
        $this->assertSame(DataCategory::error()->getValue(), $report->getCategory());
        $this->assertSame(Reason::beforeSend()->getValue(), $report->getReason());
        $this->assertSame(10, $report->getQuantity());
    }

    public function testClientReportAggregation(): void
    {
        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), 10);
        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), 10);
        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), 10);
        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), 10);
        ClientReportAggregator::getInstance()->flush();

        $this->assertCount(1, StubTransport::$events);
        $reports = StubTransport::$events[0]->getClientReports();
        $this->assertCount(1, $reports);

        $report = $reports[0];
        $this->assertSame(DataCategory::profile()->getValue(), $report->getCategory());
        $this->assertSame(Reason::eventProcessor()->getValue(), $report->getReason());
        $this->assertSame(40, $report->getQuantity());
    }

    public function testFlushDoesNotOverwriteLastEventId(): void
    {
        $hub = MyTraceLightSdk::getCurrentHub();
        $eventId = $hub->captureMessage('foo');

        $this->assertNotNull($eventId);
        $this->assertSame($eventId, $hub->getLastEventId());

        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), 10);
        ClientReportAggregator::getInstance()->flush();

        $this->assertSame($eventId, $hub->getLastEventId());
    }

    public function testNegativeQuantityDiscarded(): void
    {
        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), -10);
        ClientReportAggregator::getInstance()->flush();

        $this->assertEmpty(StubTransport::$events);
        $this->assertNotEmpty(StubLogger::$logs);
        $this->assertSame(['level' => 'debug', 'message' => 'Dropping Client report with category={category} and reason={reason} because quantity is zero or negative ({quantity})', 'context' => ['category' => 'profile', 'reason' => 'event_processor', 'quantity' => -10]], StubLogger::$logs[0]);
    }

    public function testZeroQuantityDiscarded(): void
    {
        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), 0);
        ClientReportAggregator::getInstance()->flush();

        $this->assertEmpty(StubTransport::$events);
        $this->assertCount(1, StubLogger::$logs);
        $this->assertSame(['level' => 'debug', 'message' => 'Dropping Client report with category={category} and reason={reason} because quantity is zero or negative ({quantity})', 'context' => ['category' => 'profile', 'reason' => 'event_processor', 'quantity' => 0]], StubLogger::$logs[0]);
    }

    public function testNegativeQuantityDiscardedWhenNoClientIsBound(): void
    {
        MyTraceLightSdk::setCurrentHub(new Hub());

        ClientReportAggregator::getInstance()->add(DataCategory::profile(), Reason::eventProcessor(), -10);

        MyTraceLightSdk::setCurrentHub(new Hub(new Client(new Options([
            'logger' => StubLogger::getInstance(),
        ]), StubTransport::getInstance())));

        ClientReportAggregator::getInstance()->flush();

        $this->assertEmpty(StubTransport::$events);
        $this->assertEmpty(StubLogger::$logs);
    }

    public function testAddEventForError(): void
    {
        $event = Event::createEvent();
        $event->setAttachments([
            Attachment::fromBytes('foo.txt', 'foo'),
            Attachment::fromBytes('bar.txt', 'barbaz'),
        ]);

        ClientReportAggregator::getInstance()->addEvent($event, Reason::beforeSend());

        $this->assertClientReports([
            'error' => ['before_send' => 1],
            'attachment' => ['before_send' => 9],
        ]);
    }

    public function testAddEventForTransaction(): void
    {
        $event = Event::createTransaction();
        $event->setSpans([new Span(), new Span()]);
        $event->setSdkMetadata('profile', new Profile());

        ClientReportAggregator::getInstance()->addEvent($event, Reason::ratelimitBackoff());

        $this->assertClientReports([
            'transaction' => ['ratelimit_backoff' => 1],
            'span' => ['ratelimit_backoff' => 3],
            'profile' => ['ratelimit_backoff' => 1],
        ]);
    }

    public function testAddEventForTransactionWithoutSpans(): void
    {
        ClientReportAggregator::getInstance()->addEvent(Event::createTransaction(), Reason::sampleRate());

        $this->assertClientReports([
            'transaction' => ['sample_rate' => 1],
            'span' => ['sample_rate' => 1],
        ]);
    }

    public function testAddEventForCheckIn(): void
    {
        ClientReportAggregator::getInstance()->addEvent(Event::createCheckIn(), Reason::beforeSend());

        $this->assertClientReports([
            'monitor' => ['before_send' => 1],
        ]);
    }

    public function testAddEventForLogs(): void
    {
        $event = Event::createLogs()->setLogs([
            new Log(1597790835.0, '566e3688a61d4bc888951642d6f14a19', LogLevel::info(), 'foo'),
            new Log(1597790835.0, '566e3688a61d4bc888951642d6f14a19', LogLevel::error(), 'bar'),
        ]);

        ClientReportAggregator::getInstance()->addEvent($event, Reason::ratelimitBackoff());

        $this->assertClientReports([
            'log_item' => ['ratelimit_backoff' => 2],
        ]);
    }

    public function testAddEventForMetrics(): void
    {
        $event = Event::createMetrics()->setMetrics([
            new CounterMetric('foo', 1, new TraceId('566e3688a61d4bc888951642d6f14a19'), new SpanId('566e3688a61d4bc8'), [], 1597790835.0, null),
            new DistributionMetric('bar', 12.75, new TraceId('566e3688a61d4bc888951642d6f14a19'), new SpanId('566e3688a61d4bc8'), [], 1597790835.0, Unit::millisecond()),
        ]);

        ClientReportAggregator::getInstance()->addEvent($event, Reason::ratelimitBackoff());

        $this->assertClientReports([
            'trace_metric' => ['ratelimit_backoff' => 2],
        ]);
    }

    public function testAddEventForProfileChunk(): void
    {
        ClientReportAggregator::getInstance()->addEvent(Event::createProfileChunk(), Reason::ratelimitBackoff());

        $this->assertClientReports([
            'profile_chunk' => ['ratelimit_backoff' => 1],
        ]);
    }

    public function testAddEventIgnoresClientReports(): void
    {
        ClientReportAggregator::getInstance()->addEvent(Event::createClientReport(), Reason::sendError());

        $this->assertClientReports([]);
    }

    public function testNothingIsRecordedWhenClientReportsAreDisabled(): void
    {
        MyTraceLightSdk::getCurrentHub()->bindClient(new Client(new Options([
            'send_client_reports' => false,
        ]), StubTransport::getInstance()));

        ClientReportAggregator::getInstance()->add(DataCategory::error(), Reason::beforeSend(), 1);
        ClientReportAggregator::getInstance()->addEvent(Event::createEvent(), Reason::beforeSend());

        $this->assertClientReports([]);
    }
}
