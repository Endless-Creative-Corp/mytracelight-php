<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Tracing;

use PHPUnit\Framework\TestCase;
use MyTraceLight\Client;
use MyTraceLight\Options;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Tests\ClientReport\ClientReportAssertions;
use MyTraceLight\Tests\StubTransport;
use MyTraceLight\Tracing\Span;
use MyTraceLight\Tracing\SpanContext;
use MyTraceLight\Tracing\SpanRecorder;

final class SpanRecorderTest extends TestCase
{
    use ClientReportAssertions;

    public function testAdd(): void
    {
        MyTraceLightSdk::init()->bindClient(new Client(new Options([
            'send_client_reports' => true,
        ]), StubTransport::getInstance()));

        $span1 = new class extends Span {
            public function __construct()
            {
                parent::__construct();

                $this->spanRecorder = new SpanRecorder(1);
                $this->spanRecorder->add($this);
            }

            public function getSpanRecorder(): SpanRecorder
            {
                return $this->spanRecorder;
            }
        };

        $span2 = $span1->startChild(new SpanContext());
        $span3 = $span2->startChild(new SpanContext()); // this should not end up being recorded

        $this->assertSame([$span1, $span2], $span1->getSpanRecorder()->getSpans());
        $this->assertClientReports(['span' => ['buffer_overflow' => 1]]);
    }
}
