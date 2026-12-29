<?php

declare(strict_types=1);

namespace MyTraceLight\Tests;

use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use MyTraceLight\Attachment\Attachment;
use MyTraceLight\Breadcrumb;
use MyTraceLight\CheckInStatus;
use MyTraceLight\ClientInterface;
use MyTraceLight\Event;
use MyTraceLight\EventHint;
use MyTraceLight\EventId;
use MyTraceLight\EventType;
use MyTraceLight\Integration\OTLPIntegration;
use MyTraceLight\MonitorConfig;
use MyTraceLight\MonitorSchedule;
use MyTraceLight\Options;
use MyTraceLight\Profiling\Profiles;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Severity;
use MyTraceLight\State\Hub;
use MyTraceLight\State\HubInterface;
use MyTraceLight\State\Scope;
use MyTraceLight\Tracing\PropagationContext;
use MyTraceLight\Tracing\Span;
use MyTraceLight\Tracing\SpanContext;
use MyTraceLight\Tracing\SpanId;
use MyTraceLight\Tracing\TraceId;
use MyTraceLight\Tracing\Transaction;
use MyTraceLight\Tracing\TransactionContext;
use MyTraceLight\Transport\Result;
use MyTraceLight\Transport\ResultStatus;
use MyTraceLight\Util\MyTraceLightUid;

use function MyTraceLight\addAttachment;
use function MyTraceLight\addBreadcrumb;
use function MyTraceLight\captureCheckIn;
use function MyTraceLight\captureEvent;
use function MyTraceLight\captureException;
use function MyTraceLight\captureLastError;
use function MyTraceLight\captureMessage;
use function MyTraceLight\configureScope;
use function MyTraceLight\continueTrace;
use function MyTraceLight\endContext;
use function MyTraceLight\getBaggage;
use function MyTraceLight\getOtlpTracesEndpointUrl;
use function MyTraceLight\getTraceparent;
use function MyTraceLight\init;
use function MyTraceLight\profiler;
use function MyTraceLight\startContext;
use function MyTraceLight\startTransaction;
use function MyTraceLight\trace;
use function MyTraceLight\withContext;
use function MyTraceLight\withMonitor;
use function MyTraceLight\withScope;

final class FunctionsTest extends TestCase
{
    public function testInit(): void
    {
        init(['default_integrations' => false]);

        $this->assertNotNull(MyTraceLightSdk::getCurrentHub()->getClient());
    }

    public function testInitUsesRuntimeContextStorage(): void
    {
        $storage = new StubRuntimeContextStorage();

        MyTraceLightSdk::setRuntimeContextStorage($storage);
        init(['default_integrations' => false]);

        $storage->switchTo('request');
        startContext();

        $this->assertNotNull($storage->get());

        endContext();

        $this->assertNull($storage->get());
    }

    /**
     * @dataProvider captureMessageDataProvider
     */
    public function testCaptureMessage(array $functionCallArgs, array $expectedFunctionCallArgs): void
    {
        $eventId = EventId::generate();

        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->once())
            ->method('captureMessage')
            ->with(...$expectedFunctionCallArgs)
            ->willReturn($eventId);

        MyTraceLightSdk::setCurrentHub($hub);

        $this->assertSame($eventId, captureMessage(...$functionCallArgs));
    }

    public static function captureMessageDataProvider(): \Generator
    {
        yield [
            [
                'foo',
                Severity::debug(),
            ],
            [
                'foo',
                Severity::debug(),
                null,
            ],
        ];

        yield [
            [
                'foo',
                Severity::debug(),
                new EventHint(),
            ],
            [
                'foo',
                Severity::debug(),
                new EventHint(),
            ],
        ];
    }

    /**
     * @dataProvider captureExceptionDataProvider
     */
    public function testCaptureException(array $functionCallArgs, array $expectedFunctionCallArgs): void
    {
        $eventId = EventId::generate();

        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->once())
            ->method('captureException')
            ->with(...$expectedFunctionCallArgs)
            ->willReturn($eventId);

        MyTraceLightSdk::setCurrentHub($hub);

        $this->assertSame($eventId, captureException(...$functionCallArgs));
    }

    public static function captureExceptionDataProvider(): \Generator
    {
        yield [
            [
                new \Exception('foo'),
            ],
            [
                new \Exception('foo'),
                null,
            ],
        ];

        yield [
            [
                new \Exception('foo'),
                new EventHint(),
            ],
            [
                new \Exception('foo'),
                new EventHint(),
            ],
        ];
    }

    public function testCaptureEvent(): void
    {
        $event = Event::createEvent();
        $hint = new EventHint();

        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->once())
            ->method('captureEvent')
            ->with($event, $hint)
            ->willReturn($event->getId());

        MyTraceLightSdk::setCurrentHub($hub);

        $this->assertSame($event->getId(), captureEvent($event, $hint));
    }

    /**
     * @dataProvider captureLastErrorDataProvider
     */
    public function testCaptureLastError(array $functionCallArgs, array $expectedFunctionCallArgs): void
    {
        $eventId = EventId::generate();

        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->once())
            ->method('captureLastError')
            ->with(...$expectedFunctionCallArgs)
            ->willReturn($eventId);

        MyTraceLightSdk::setCurrentHub($hub);

        @trigger_error('foo', \E_USER_NOTICE);

        $this->assertSame($eventId, captureLastError(...$functionCallArgs));
    }

    public static function captureLastErrorDataProvider(): \Generator
    {
        yield [
            [],
            [null],
        ];

        yield [
            [new EventHint()],
            [new EventHint()],
        ];
    }

    public function testCaptureCheckIn(): void
    {
        $checkInId = MyTraceLightUid::generate();
        $monitorConfig = new MonitorConfig(
            MonitorSchedule::crontab('*/5 * * * *'),
            5,
            30,
            'UTC'
        );

        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->once())
            ->method('captureCheckIn')
            ->with('test-crontab', CheckInStatus::ok(), 10, $monitorConfig, $checkInId)
            ->willReturn($checkInId);

        MyTraceLightSdk::setCurrentHub($hub);

        $this->assertSame($checkInId, captureCheckIn(
            'test-crontab',
            CheckInStatus::ok(),
            10,
            $monitorConfig,
            $checkInId
        ));
    }

    public function testWithMonitor(): void
    {
        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->exactly(2))
            ->method('captureCheckIn')
            ->with(
                $this->callback(static function (string $slug): bool {
                    return $slug === 'test-crontab';
                }),
                $this->callback(static function (CheckInStatus $checkInStatus): bool {
                    // just check for type CheckInStatus
                    return true;
                }),
                $this->anything(),
                $this->callback(static function (MonitorConfig $monitorConfig): bool {
                    return $monitorConfig->getSchedule()->getValue() === '*/5 * * * *'
                        && $monitorConfig->getSchedule()->getType() === MonitorSchedule::TYPE_CRONTAB
                        && $monitorConfig->getCheckinMargin() === 5
                        && $monitorConfig->getMaxRuntime() === 30
                        && $monitorConfig->getTimezone() === 'UTC';
                })
            );

        MyTraceLightSdk::setCurrentHub($hub);

        withMonitor('test-crontab', static function () {
            // Do something...
        }, new MonitorConfig(
            new MonitorSchedule(MonitorSchedule::TYPE_CRONTAB, '*/5 * * * *'),
            5,
            30,
            'UTC'
        ));
    }

    public function testWithMonitorCallableThrows(): void
    {
        $this->expectException(\Exception::class);

        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->exactly(2))
            ->method('captureCheckIn')
            ->with(
                $this->callback(static function (string $slug): bool {
                    return $slug === 'test-crontab';
                }),
                $this->callback(static function (CheckInStatus $checkInStatus): bool {
                    // just check for type CheckInStatus
                    return true;
                }),
                $this->anything(),
                $this->callback(static function (MonitorConfig $monitorConfig): bool {
                    return $monitorConfig->getSchedule()->getValue() === '*/5 * * * *'
                        && $monitorConfig->getSchedule()->getType() === MonitorSchedule::TYPE_CRONTAB
                        && $monitorConfig->getCheckinMargin() === 5
                        && $monitorConfig->getMaxRuntime() === 30
                        && $monitorConfig->getTimezone() === 'UTC';
                })
            );

        MyTraceLightSdk::setCurrentHub($hub);

        withMonitor('test-crontab', static function () {
            throw new \Exception();
        }, new MonitorConfig(
            new MonitorSchedule(MonitorSchedule::TYPE_CRONTAB, '*/5 * * * *'),
            5,
            30,
            'UTC'
        ));
    }

    public function testAddBreadcrumb(): void
    {
        $breadcrumb = new Breadcrumb(Breadcrumb::LEVEL_ERROR, Breadcrumb::TYPE_ERROR, 'error_reporting');

        /** @var ClientInterface&MockObject $client */
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('getOptions')
            ->willReturn(new Options(['default_integrations' => false]));

        MyTraceLightSdk::getCurrentHub()->bindClient($client);

        addBreadcrumb($breadcrumb);
        configureScope(function (Scope $scope) use ($breadcrumb): void {
            $event = $scope->applyToEvent(Event::createEvent());

            $this->assertNotNull($event);
            $this->assertSame([$breadcrumb], $event->getBreadcrumbs());
        });
    }

    public function testAddAttachment(): void
    {
        $attachment = Attachment::fromBytes('test.txt', 'test');
        $scope = new Scope();
        MyTraceLightSdk::setCurrentHub(new Hub(null, $scope));

        addAttachment($attachment);

        $event = $scope->applyToEvent(Event::createEvent());

        $this->assertNotNull($event);
        $this->assertSame([$attachment], $event->getAttachments());
        $this->assertSame('void', (string) (new \ReflectionFunction('MyTraceLight\addAttachment'))->getReturnType());
    }

    public function testWithScope(): void
    {
        $returnValue = withScope(static function (): string {
            return 'foobarbaz';
        });

        $this->assertSame('foobarbaz', $returnValue);
    }

    public function testConfigureScope(): void
    {
        $callbackInvoked = false;

        configureScope(static function () use (&$callbackInvoked): void {
            $callbackInvoked = true;
        });

        $this->assertTrue($callbackInvoked);
    }

    public function testStartAndEndContext(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();

        startContext();

        $requestHub = MyTraceLightSdk::getCurrentHub();

        $this->assertNotSame($globalHub, $requestHub);

        endContext();

        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testStartContextForwardsProvidedHub(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();
        $hub = new Hub();

        startContext($hub);

        $this->assertSame($hub, MyTraceLightSdk::getCurrentHub());

        endContext();

        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testWithContext(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();

        $result = withContext(function () use ($globalHub): string {
            $this->assertNotSame($globalHub, MyTraceLightSdk::getCurrentHub());

            return 'ok';
        });

        $this->assertSame('ok', $result);
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testNestedWithContextReusesOuterContext(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();
        $outerHub = null;
        $innerHub = null;

        withContext(function () use (&$outerHub, &$innerHub, $globalHub): void {
            $outerHub = MyTraceLightSdk::getCurrentHub();

            configureScope(static function (Scope $scope): void {
                $scope->setTag('outer', 'yes');
            });

            withContext(static function () use (&$innerHub): void {
                $innerHub = MyTraceLightSdk::getCurrentHub();
            });

            $event = Event::createEvent();

            configureScope(static function (Scope $scope) use (&$event): void {
                $event = $scope->applyToEvent($event);
            });

            $this->assertNotSame($globalHub, MyTraceLightSdk::getCurrentHub());
            $this->assertSame('yes', $event->getTags()['outer'] ?? null);
        });

        $this->assertNotNull($outerHub);
        $this->assertNotNull($innerHub);
        $this->assertSame($outerHub, $innerHub);
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testWithContextAlwaysEndsContextWithOptionalTimeout(): void
    {
        /** @var ClientInterface&MockObject $client */
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->atLeastOnce())
            ->method('getOptions')
            ->willReturn(new Options());
        $client->expects($this->once())
            ->method('flush')
            ->with(13)
            ->willReturn(new Result(ResultStatus::success()));

        MyTraceLightSdk::init()->bindClient($client);

        try {
            withContext(static function (): void {
                throw new \RuntimeException('callback failed');
            }, 13);

            $this->fail('The callback exception should be rethrown.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('callback failed', $exception->getMessage());
        }
    }

    public function testStartTransaction(): void
    {
        $transactionContext = new TransactionContext('foo');
        $transaction = new Transaction($transactionContext);
        $customSamplingContext = ['foo' => 'bar'];

        $hub = $this->createMock(HubInterface::class);
        $hub->expects($this->once())
            ->method('startTransaction')
            ->with($transactionContext, $customSamplingContext)
            ->willReturn($transaction);

        MyTraceLightSdk::setCurrentHub($hub);

        $this->assertSame($transaction, startTransaction($transactionContext, $customSamplingContext));
    }

    public function testTraceReturnsClosureResult(): void
    {
        $returnValue = 'foo';

        $result = trace(static function () use ($returnValue) {
            return $returnValue;
        }, new SpanContext());

        $this->assertSame($returnValue, $result);
    }

    public function testTraceCorrectlyReplacesAndRestoresCurrentSpan(): void
    {
        $hub = new Hub();

        $transaction = new Transaction(TransactionContext::make());
        $transaction->setSampled(true);

        $hub->setSpan($transaction);

        MyTraceLightSdk::setCurrentHub($hub);

        $this->assertSame($transaction, $hub->getSpan());

        trace(function () use ($transaction, $hub) {
            $this->assertNotSame($transaction, $hub->getSpan());
        }, new SpanContext());

        $this->assertSame($transaction, $hub->getSpan());

        try {
            trace(static function () {
                throw new \RuntimeException('Throwing should still restore the previous span');
            }, new SpanContext());
        } catch (\RuntimeException $e) {
            $this->assertSame($transaction, $hub->getSpan());
        }
    }

    public function testTraceDoesntCreateSpanIfTransactionIsNotSampled(): void
    {
        $scope = $this->createMock(Scope::class);

        $hub = new Hub(null, $scope);

        $transaction = new Transaction(TransactionContext::make());
        $transaction->setSampled(false);

        $scope->expects($this->never())
            ->method('setSpan');
        $scope->expects($this->exactly(3))
            ->method('getSpan')
            ->willReturn($transaction);

        MyTraceLightSdk::setCurrentHub($hub);

        trace(function () use ($transaction, $hub) {
            $this->assertSame($transaction, $hub->getSpan());
        }, SpanContext::make());

        $this->assertSame($transaction, $hub->getSpan());
    }

    public function testTraceparentWithTracingDisabled(): void
    {
        $propagationContext = PropagationContext::fromDefaults();
        $propagationContext->setTraceId(new TraceId('566e3688a61d4bc888951642d6f14a19'));
        $propagationContext->setSpanId(new SpanId('566e3688a61d4bc8'));

        $scope = new Scope($propagationContext);

        $hub = new Hub(null, $scope);

        MyTraceLightSdk::setCurrentHub($hub);

        $traceParent = getTraceparent();

        $this->assertSame('566e3688a61d4bc888951642d6f14a19-566e3688a61d4bc8', $traceParent);
    }

    public function testTraceparentWithTracingEnabled(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('getOptions')
            ->willReturn(new Options([
                'traces_sample_rate' => 1.0,
            ]));

        $hub = new Hub($client);

        MyTraceLightSdk::setCurrentHub($hub);

        $spanContext = (new SpanContext())
            ->setTraceId(new TraceId('566e3688a61d4bc888951642d6f14a19'))
            ->setSpanId(new SpanId('566e3688a61d4bc8'));

        $span = new Span($spanContext);

        $hub->setSpan($span);

        $traceParent = getTraceparent();

        $this->assertSame('566e3688a61d4bc888951642d6f14a19-566e3688a61d4bc8', $traceParent);
    }

    public function testTraceHeadersAreEmptyWhenExternalPropagationContextIsActive(): void
    {
        $propagationContext = PropagationContext::fromDefaults();
        $propagationContext->setTraceId(new TraceId('566e3688a61d4bc888951642d6f14a19'));
        $propagationContext->setSpanId(new SpanId('566e3688a61d4bc8'));

        Scope::registerExternalPropagationContext(static function (): array {
            return [
                'trace_id' => '771a43a4192642f0b136d5159a501700',
                'span_id' => '1234567890abcdef',
            ];
        });

        MyTraceLightSdk::setCurrentHub(new Hub(null, new Scope($propagationContext)));

        $this->assertSame('', getTraceparent());
        $this->assertSame('', getBaggage());

        Scope::clearExternalPropagationContext();
    }

    public function testBaggageWithTracingDisabled(): void
    {
        $propagationContext = PropagationContext::fromDefaults();
        $propagationContext->setTraceId(new TraceId('566e3688a61d4bc888951642d6f14a19'));
        $propagationContext->setSampleRand(0.25);

        $scope = new Scope($propagationContext);

        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->atLeastOnce())
            ->method('getOptions')
            ->willReturn(new Options([
                'release' => '1.0.0',
                'environment' => 'development',
            ]));

        $hub = new Hub($client, $scope);

        MyTraceLightSdk::setCurrentHub($hub);

        $baggage = getBaggage();

        $this->assertSame('mytracelight-trace_id=566e3688a61d4bc888951642d6f14a19,mytracelight-sample_rand=0.25,mytracelight-release=1.0.0,mytracelight-environment=development', $baggage);
    }

    public function testBaggageWithTracingEnabled(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->atLeastOnce())
            ->method('getOptions')
            ->willReturn(new Options([
                'traces_sample_rate' => 1.0,
                'release' => '1.0.0',
                'environment' => 'development',
            ]));

        $hub = new Hub($client);

        MyTraceLightSdk::setCurrentHub($hub);

        $transactionContext = new TransactionContext();
        $transactionContext->setName('Test');
        $transactionContext->setTraceId(new TraceId('566e3688a61d4bc888951642d6f14a19'));
        $transactionContext->getMetadata()->setSampleRand(0.25);

        $transaction = startTransaction($transactionContext);

        $spanContext = new SpanContext();

        $span = $transaction->startChild($spanContext);

        $hub->setSpan($span);

        $baggage = getBaggage();

        $this->assertSame('mytracelight-trace_id=566e3688a61d4bc888951642d6f14a19,mytracelight-sample_rate=1,mytracelight-transaction=Test,mytracelight-release=1.0.0,mytracelight-environment=development,mytracelight-sampled=true,mytracelight-sample_rand=0.25', $baggage);
    }

    public function testTraceHeadersUseTheGivenHub(): void
    {
        $currentHubClient = $this->createMock(ClientInterface::class);
        $currentHubClient->method('getOptions')->willReturn(new Options(['traces_sample_rate' => 1.0]));

        $currentHub = new Hub($currentHubClient);
        $currentHub->setSpan($currentHub->startTransaction(new TransactionContext()));

        MyTraceLightSdk::setCurrentHub($currentHub);

        $client = $this->createMock(ClientInterface::class);
        $client->method('getOptions')->willReturn(new Options(['traces_sample_rate' => 1.0]));

        $hub = new Hub($client);
        $transaction = $hub->startTransaction(new TransactionContext());
        $hub->setSpan($transaction);

        $this->assertSame($transaction->toTraceparent(), getTraceparent($hub));
        $this->assertSame($transaction->toBaggage(), getBaggage($hub));
    }

    public function testBaggageUsesTheGivenHubWithoutASpan(): void
    {
        $currentHubClient = $this->createMock(ClientInterface::class);
        $currentHubClient->method('getOptions')->willReturn(new Options(['release' => 'current-hub-release']));

        MyTraceLightSdk::setCurrentHub(new Hub($currentHubClient));

        $client = $this->createMock(ClientInterface::class);
        $client->method('getOptions')->willReturn(new Options(['release' => 'given-hub-release']));

        $hub = new Hub($client);

        $baggage = getBaggage($hub);

        $this->assertStringContainsString('mytracelight-release=given-hub-release', $baggage);
        $this->assertStringNotContainsString('current-hub-release', $baggage);
    }

    public function testGetOtlpTracesEndpointUrlFallsBackToDsn(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('getIntegration')
            ->with(OTLPIntegration::class)
            ->willReturn(null);
        $client->expects($this->once())
            ->method('getOptions')
            ->willReturn(new Options([
                'dsn' => 'https://public@example.com/1',
            ]));

        MyTraceLightSdk::setCurrentHub(new Hub($client));

        $this->assertSame('https://example.com/api/1/integration/otlp/v1/traces/', getOtlpTracesEndpointUrl());
    }

    public function testGetOtlpTracesEndpointUrlPrefersCollectorUrl(): void
    {
        $integration = new OTLPIntegration(false, 'http://collector:4318/v1/traces');

        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('getIntegration')
            ->with(OTLPIntegration::class)
            ->willReturn($integration);
        $client->method('getOptions')
            ->willReturn(new Options([
                'dsn' => 'https://public@example.com/1',
            ]));

        MyTraceLightSdk::setCurrentHub(new Hub($client));

        $this->assertSame('http://collector:4318/v1/traces', getOtlpTracesEndpointUrl());
    }

    public function testContinueTrace(): void
    {
        $hub = new Hub();

        MyTraceLightSdk::setCurrentHub($hub);

        $transactionContext = continueTrace(
            '566e3688a61d4bc888951642d6f14a19-566e3688a61d4bc8-1',
            'mytracelight-trace_id=566e3688a61d4bc888951642d6f14a19'
        );

        $this->assertSame('566e3688a61d4bc888951642d6f14a19', (string) $transactionContext->getTraceId());
        $this->assertSame('566e3688a61d4bc8', (string) $transactionContext->getParentSpanId());
        $this->assertTrue($transactionContext->getParentSampled());

        configureScope(function (Scope $scope): void {
            $propagationContext = $scope->getPropagationContext();

            $this->assertSame('566e3688a61d4bc888951642d6f14a19', (string) $propagationContext->getTraceId());
            $this->assertSame('566e3688a61d4bc8', (string) $propagationContext->getParentSpanId());

            $dynamicSamplingContext = $propagationContext->getDynamicSamplingContext();

            $this->assertSame('566e3688a61d4bc888951642d6f14a19', (string) $dynamicSamplingContext->get('trace_id'));
            $this->assertTrue($dynamicSamplingContext->isFrozen());
        });
    }

    public function testContinueTraceWhenOrgMismatch(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('getOptions')
            ->willReturn(new Options([
                'strict_trace_continuation' => true,
                'org_id' => 1,
            ]));

        $hub = new Hub($client);
        MyTraceLightSdk::setCurrentHub($hub);

        $transactionContext = continueTrace(
            '566e3688a61d4bc888951642d6f14a19-566e3688a61d4bc8-1',
            'mytracelight-org_id=2'
        );

        $newTraceId = (string) $transactionContext->getTraceId();
        $newSampleRand = $transactionContext->getMetadata()->getSampleRand();

        $this->assertNotSame('566e3688a61d4bc888951642d6f14a19', $newTraceId);
        $this->assertNotEmpty($newTraceId);
        $this->assertNull($transactionContext->getParentSpanId());
        $this->assertNull($transactionContext->getParentSampled());
        $this->assertNull($transactionContext->getMetadata()->getDynamicSamplingContext());
        $this->assertNotNull($newSampleRand);

        configureScope(function (Scope $scope) use ($newTraceId, $newSampleRand): void {
            $propagationContext = $scope->getPropagationContext();

            $this->assertSame($newTraceId, (string) $propagationContext->getTraceId());
            $this->assertNull($propagationContext->getParentSpanId());
            $this->assertNull($propagationContext->getDynamicSamplingContext());
            $this->assertSame($newSampleRand, $propagationContext->getSampleRand());
        });
    }

    public function testContinueTraceWhenOrgMatch(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('getOptions')
            ->willReturn(new Options([
                'strict_trace_continuation' => true,
                'org_id' => 1,
            ]));

        $hub = new Hub($client);
        MyTraceLightSdk::setCurrentHub($hub);

        $transactionContext = continueTrace(
            '566e3688a61d4bc888951642d6f14a19-566e3688a61d4bc8-1',
            'mytracelight-org_id=1'
        );

        $this->assertSame('566e3688a61d4bc888951642d6f14a19', (string) $transactionContext->getTraceId());
        $this->assertSame('566e3688a61d4bc8', (string) $transactionContext->getParentSpanId());
        $this->assertTrue($transactionContext->getParentSampled());

        configureScope(function (Scope $scope): void {
            $propagationContext = $scope->getPropagationContext();

            $this->assertSame('566e3688a61d4bc888951642d6f14a19', (string) $propagationContext->getTraceId());
            $this->assertSame('566e3688a61d4bc8', (string) $propagationContext->getParentSpanId());

            $dynamicSamplingContext = $propagationContext->getDynamicSamplingContext();

            $this->assertNotNull($dynamicSamplingContext);
            $this->assertSame('1', $dynamicSamplingContext->get('org_id'));
        });
    }

    /**
     * @requires extension excimer
     */
    public function testProfilerStartAndStopCaptureProfileChunk(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->method('getOptions')
            ->willReturn(new Options([
                'profile_lifecycle' => 'manual',
                'profile_session_sample_rate' => 1.0,
            ]));

        $client->expects($this->once())
            ->method('captureEvent')
            ->with($this->callback(static function (Event $event): bool {
                return $event->getType() === EventType::profileChunk() && $event->getProfileChunk() !== null;
            }));

        MyTraceLightSdk::setCurrentHub(new Hub($client));

        profiler()->start();

        $this->assertTrue(Profiles::getInstance()->continuousProfiler()->isRunning());

        self::busyWait(0.05);

        profiler()->stop();

        $this->assertFalse(Profiles::getInstance()->continuousProfiler()->isRunning());
    }

    /**
     * @requires extension excimer
     */
    public function testProfilerStopDoesNotStopTraceLifecycleProfiler(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->method('getOptions')
            ->willReturn(new Options([
                'profile_lifecycle' => 'trace',
                'profile_session_sample_rate' => 1.0,
            ]));

        $client->expects($this->once())
            ->method('captureEvent')
            ->with($this->callback(static function (Event $event): bool {
                return $event->getType() === EventType::profileChunk() && $event->getProfileChunk() !== null;
            }));

        MyTraceLightSdk::setCurrentHub(new Hub($client));

        $profiler = Profiles::getInstance()->continuousProfiler();
        $profiler->start();

        self::busyWait(0.05);

        profiler()->stop();

        $this->assertTrue($profiler->isRunning());

        $profiler->stop();
    }

    /**
     * @requires extension excimer
     */
    public function testProfilerPauseAndResumePauseAndResumeManualLifecycleProfiler(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->method('getOptions')
            ->willReturn(new Options([
                'profile_lifecycle' => 'manual',
                'profile_session_sample_rate' => 1.0,
            ]));

        MyTraceLightSdk::setCurrentHub(new Hub($client));

        $profiler = Profiles::getInstance()->continuousProfiler();

        profiler()->start();
        profiler()->pause();

        $this->assertTrue($profiler->isPaused());

        profiler()->resume();

        $this->assertFalse($profiler->isPaused());

        profiler()->stop();
    }

    /**
     * @requires extension excimer
     */
    public function testProfilerPauseDoesNotPauseTraceLifecycleProfiler(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->method('getOptions')
            ->willReturn(new Options([
                'profile_lifecycle' => 'trace',
                'profile_session_sample_rate' => 1.0,
            ]));

        MyTraceLightSdk::setCurrentHub(new Hub($client));

        $profiler = Profiles::getInstance()->continuousProfiler();
        $profiler->start();

        profiler()->pause();

        $this->assertFalse($profiler->isPaused());

        $profiler->stop();
    }

    private static function busyWait(float $seconds): void
    {
        $end = microtime(true) + $seconds;

        while (microtime(true) < $end) {
            // Burn CPU so that Excimer collects samples
        }
    }
}
