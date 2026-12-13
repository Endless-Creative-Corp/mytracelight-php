<?php

declare(strict_types=1);

namespace MyTraceLight\Tests;

use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use MyTraceLight\Breadcrumb;
use MyTraceLight\Client;
use MyTraceLight\ClientInterface;
use MyTraceLight\Event;
use MyTraceLight\Logs\Logs;
use MyTraceLight\Metrics\TraceMetrics;
use MyTraceLight\Options;
use MyTraceLight\Profiling\ContinuousProfiler;
use MyTraceLight\Profiling\Profiles;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\State\Hub;
use MyTraceLight\State\HubInterface;
use MyTraceLight\State\Scope;
use MyTraceLight\Tracing\Span;
use MyTraceLight\Tracing\SpanContext;
use MyTraceLight\Tracing\TransactionContext;
use MyTraceLight\Transport\Result;
use MyTraceLight\Transport\ResultStatus;

final class MyTraceLightSdkTest extends TestCase
{
    public function testInit(): void
    {
        $hub1 = MyTraceLightSdk::init();
        $hub2 = MyTraceLightSdk::getCurrentHub();

        $this->assertSame($hub1, $hub2);
        $this->assertNotSame(MyTraceLightSdk::init(), MyTraceLightSdk::init());
    }

    public function testGetCurrentHub(): void
    {
        MyTraceLightSdk::init();

        $hub2 = MyTraceLightSdk::getCurrentHub();
        $hub3 = MyTraceLightSdk::getCurrentHub();

        $this->assertSame($hub2, $hub3);
    }

    public function testSetCurrentHub(): void
    {
        $hub = new Hub();

        $this->assertSame($hub, MyTraceLightSdk::setCurrentHub($hub));
        $this->assertSame($hub, MyTraceLightSdk::getCurrentHub());
    }

    public function testStartAndEndContextIsolateScopeData(): void
    {
        MyTraceLightSdk::init();

        MyTraceLightSdk::getCurrentHub()->configureScope(static function (Scope $scope): void {
            $scope->setTag('baseline', 'yes');
        });

        MyTraceLightSdk::startContext();

        MyTraceLightSdk::getCurrentHub()->configureScope(static function (Scope $scope): void {
            $scope->setTag('request', 'yes');
        });

        MyTraceLightSdk::endContext();

        $event = Event::createEvent();

        MyTraceLightSdk::getCurrentHub()->configureScope(static function (Scope $scope) use (&$event): void {
            $event = $scope->applyToEvent($event);
        });

        $this->assertArrayHasKey('baseline', $event->getTags());
        $this->assertArrayNotHasKey('request', $event->getTags());
    }

    public function testStartContextDoesNotInheritBaselineSpan(): void
    {
        MyTraceLightSdk::init();

        $baselineSpan = new Span(new SpanContext());
        MyTraceLightSdk::getCurrentHub()->setSpan($baselineSpan);

        MyTraceLightSdk::startContext();
        $contextHub = MyTraceLightSdk::getCurrentHub();

        $this->assertNull($contextHub->getSpan());

        MyTraceLightSdk::endContext();

        $this->assertSame($baselineSpan, MyTraceLightSdk::getCurrentHub()->getSpan());
    }

    public function testStartContextUsesProvidedHubAsIs(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();
        $span = new Span(new SpanContext());
        $hub = new Hub();
        $hub->setSpan($span);
        $traceparent = '';
        $hub->configureScope(static function (Scope $scope) use (&$traceparent): void {
            $traceparent = $scope->getPropagationContext()->toTraceparent();
        });

        MyTraceLightSdk::startContext($hub);

        $this->assertSame($hub, MyTraceLightSdk::getCurrentHub());
        $this->assertSame($span, MyTraceLightSdk::getCurrentHub()->getSpan());
        $this->assertSame($traceparent, $this->getCurrentScopeTraceparent());

        MyTraceLightSdk::endContext();

        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testStartContextCreatesFreshPropagationContext(): void
    {
        MyTraceLightSdk::init();

        $globalTraceparent = $this->getCurrentScopeTraceparent();

        MyTraceLightSdk::startContext();
        $firstContextTraceparent = $this->getCurrentScopeTraceparent();
        MyTraceLightSdk::endContext();

        MyTraceLightSdk::startContext();
        $secondContextTraceparent = $this->getCurrentScopeTraceparent();
        MyTraceLightSdk::endContext();

        $this->assertNotSame($globalTraceparent, $firstContextTraceparent);
        $this->assertNotSame($firstContextTraceparent, $secondContextTraceparent);
    }

    public function testWithContextResetsSpanAndTransactionAcrossInvocations(): void
    {
        MyTraceLightSdk::init();

        MyTraceLightSdk::withContext(function (): void {
            $transaction = MyTraceLightSdk::getCurrentHub()->startTransaction(new TransactionContext('request-1'));
            MyTraceLightSdk::getCurrentHub()->setSpan($transaction);

            $this->assertSame($transaction, MyTraceLightSdk::getCurrentHub()->getSpan());
            $this->assertSame($transaction, MyTraceLightSdk::getCurrentHub()->getTransaction());
        });

        MyTraceLightSdk::withContext(function (): void {
            $this->assertNull(MyTraceLightSdk::getCurrentHub()->getSpan());
            $this->assertNull(MyTraceLightSdk::getCurrentHub()->getTransaction());
        });
    }

    public function testNestedStartContextIsNoOp(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();

        MyTraceLightSdk::startContext();
        $firstContextHub = MyTraceLightSdk::getCurrentHub();

        MyTraceLightSdk::startContext();
        $secondContextHub = MyTraceLightSdk::getCurrentHub();

        $this->assertNotSame($globalHub, $firstContextHub);
        $this->assertSame($firstContextHub, $secondContextHub);

        MyTraceLightSdk::endContext();
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());

        MyTraceLightSdk::endContext();
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testNestedStartContextIgnoresProvidedHub(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();

        MyTraceLightSdk::startContext();
        $contextHub = MyTraceLightSdk::getCurrentHub();

        MyTraceLightSdk::startContext(new Hub());

        $this->assertSame($contextHub, MyTraceLightSdk::getCurrentHub());

        MyTraceLightSdk::endContext();

        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testRuntimeContextStorageIsolatesConcurrentExecutions(): void
    {
        $storage = new StubRuntimeContextStorage();
        MyTraceLightSdk::setRuntimeContextStorage($storage);
        $globalHub = MyTraceLightSdk::init();

        $storage->switchTo('first');
        MyTraceLightSdk::startContext();

        $firstContext = MyTraceLightSdk::getCurrentRuntimeContext();
        $firstLogsAggregator = $firstContext->getLogsAggregator();
        $firstMetricsAggregator = $firstContext->getMetricsAggregator();
        $firstHub = new Hub();

        MyTraceLightSdk::setCurrentHub($firstHub);

        $this->assertSame($firstHub, $firstContext->getHub());

        $firstHub->configureScope(static function (Scope $scope): void {
            $scope->setTag('execution', 'first');
        });

        $storage->switchTo('second');
        MyTraceLightSdk::startContext();

        $secondContext = MyTraceLightSdk::getCurrentRuntimeContext();
        $secondHub = $secondContext->getHub();

        $secondHub->configureScope(static function (Scope $scope): void {
            $scope->setTag('execution', 'second');
        });

        $this->assertNotSame($firstContext, $secondContext);
        $this->assertNotSame($firstHub, $secondHub);
        $this->assertNotSame($firstLogsAggregator, $secondContext->getLogsAggregator());
        $this->assertNotSame($firstMetricsAggregator, $secondContext->getMetricsAggregator());

        $storage->switchTo('first');

        $this->assertSame($firstContext, MyTraceLightSdk::getCurrentRuntimeContext());
        $this->assertSame('first', $this->getCurrentScopeTag('execution'));

        $storage->switchTo('second');

        $this->assertSame($secondContext, MyTraceLightSdk::getCurrentRuntimeContext());
        $this->assertSame('second', $this->getCurrentScopeTag('execution'));

        MyTraceLightSdk::endContext();

        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());

        $storage->switchTo('first');

        $this->assertSame($firstContext, MyTraceLightSdk::getCurrentRuntimeContext());

        MyTraceLightSdk::endContext();

        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testRuntimeContextStorageCanReleaseAbandonedExecutions(): void
    {
        $storage = new StubRuntimeContextStorage();
        MyTraceLightSdk::setRuntimeContextStorage($storage);
        $globalHub = MyTraceLightSdk::init();

        $storage->switchTo('abandoned');
        MyTraceLightSdk::startContext();

        $abandonedContext = MyTraceLightSdk::getCurrentRuntimeContext();

        $storage->release('abandoned');

        $this->assertNotSame($abandonedContext, MyTraceLightSdk::getCurrentRuntimeContext());
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testRepeatedEndContextWithRuntimeContextStorageIsNoOp(): void
    {
        /** @var ClientInterface&MockObject $client */
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('getOptions')
            ->willReturn(new Options());
        $client->expects($this->once())
            ->method('flush')
            ->willReturn(new Result(ResultStatus::success()));

        $storage = new StubRuntimeContextStorage();
        MyTraceLightSdk::setRuntimeContextStorage($storage);
        $globalHub = MyTraceLightSdk::init();
        $globalHub->bindClient($client);

        $storage->switchTo('request');
        MyTraceLightSdk::startContext();
        MyTraceLightSdk::endContext();

        $this->assertNull($storage->get());

        MyTraceLightSdk::endContext();

        $this->assertNull($storage->get());
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testInitClearsContextStoredByPreviousManager(): void
    {
        /** @var ClientInterface&MockObject $firstClient */
        $firstClient = $this->createMock(ClientInterface::class);
        $firstClient->expects($this->never())
            ->method('flush');

        /** @var ClientInterface&MockObject $secondClient */
        $secondClient = $this->createMock(ClientInterface::class);
        $secondClient->expects($this->once())
            ->method('getOptions')
            ->willReturn(new Options());
        $secondClient->expects($this->once())
            ->method('flush')
            ->willReturn(new Result(ResultStatus::success()));

        $storage = new StubRuntimeContextStorage();
        MyTraceLightSdk::setRuntimeContextStorage($storage);
        MyTraceLightSdk::init()->bindClient($firstClient);

        $storage->switchTo('request');
        MyTraceLightSdk::startContext();
        $previousHub = MyTraceLightSdk::getCurrentHub();

        $freshHub = MyTraceLightSdk::init();

        $this->assertNull($storage->get());
        $this->assertNotSame($previousHub, $freshHub);

        $freshHub->bindClient($secondClient);

        MyTraceLightSdk::endContext();

        $this->assertNull($storage->get());

        MyTraceLightSdk::startContext();

        $this->assertNotNull($storage->get());
        $this->assertSame($secondClient, MyTraceLightSdk::getCurrentHub()->getClient());

        MyTraceLightSdk::endContext();
    }

    public function testReplacingRuntimeContextStorageDiscardsContextFromPreviousStorage(): void
    {
        $firstStorage = new StubRuntimeContextStorage();
        $secondStorage = new StubRuntimeContextStorage();

        MyTraceLightSdk::setRuntimeContextStorage($firstStorage);
        $globalHub = MyTraceLightSdk::init();
        MyTraceLightSdk::startContext();

        $this->assertNotNull($firstStorage->get());

        MyTraceLightSdk::setRuntimeContextStorage($secondStorage);

        $this->assertNull($firstStorage->get());
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());

        MyTraceLightSdk::startContext();

        $this->assertNull($firstStorage->get());
        $this->assertSame(MyTraceLightSdk::getCurrentRuntimeContext(), $secondStorage->get());

        MyTraceLightSdk::endContext();
    }

    public function testUnregisteringRuntimeContextStorageRestoresProcessLocalContext(): void
    {
        $storage = new StubRuntimeContextStorage();

        MyTraceLightSdk::setRuntimeContextStorage($storage);
        $globalHub = MyTraceLightSdk::init();
        MyTraceLightSdk::startContext();

        $this->assertNotNull($storage->get());

        MyTraceLightSdk::setRuntimeContextStorage(null);

        $this->assertNull($storage->get());
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());

        MyTraceLightSdk::startContext();

        $this->assertNull($storage->get());
        $this->assertNotSame($globalHub, MyTraceLightSdk::getCurrentHub());

        MyTraceLightSdk::endContext();

        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testEndContextFlushesClientTransportWithOptionalTimeout(): void
    {
        /** @var ClientInterface&MockObject $client */
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->atLeastOnce())
            ->method('getOptions')
            ->willReturn(new Options());
        $client->expects($this->once())
            ->method('flush')
            ->with(12)
            ->willReturn(new Result(ResultStatus::success()));

        MyTraceLightSdk::init()->bindClient($client);

        MyTraceLightSdk::startContext();
        MyTraceLightSdk::endContext(12);
    }

    /**
     * @requires extension excimer
     */
    public function testFlushSendsCollectedProfileSamplesAndKeepsProfiling(): void
    {
        StubTransport::$events = [];

        MyTraceLightSdk::init()->bindClient(new Client(new Options(['profile_session_sample_rate' => 1.0]), StubTransport::getInstance()));

        $profiler = Profiles::getInstance()->continuousProfiler();
        $profiler->start();

        $profilerId = $profiler->getProfilerId();

        self::busyWait(0.05);

        MyTraceLightSdk::flush();

        $this->assertTrue($profiler->isRunning());
        $this->assertSame($profilerId, $profiler->getProfilerId());
        $this->assertCount(1, StubTransport::$events);

        $profileChunk = StubTransport::$events[0]->getProfileChunk();

        $this->assertNotNull($profileChunk);
        $this->assertSame($profilerId, $profileChunk->getProfilerId());

        self::busyWait(0.05);

        $profiler->stop();

        $this->assertCount(2, StubTransport::$events);
    }

    /**
     * @requires extension excimer
     */
    public function testEndContextStopsProfilerForUnfinishedRootSpans(): void
    {
        StubTransport::$events = [];

        self::initWithProfileLifecycleTrace();

        $profiler = Profiles::getInstance()->continuousProfiler();

        MyTraceLightSdk::startContext();
        MyTraceLightSdk::getCurrentHub()->startTransaction(TransactionContext::make());

        $this->assertTrue($profiler->isRunning());

        self::busyWait(0.05);

        MyTraceLightSdk::endContext();

        $this->assertFalse($profiler->isRunning());
        $this->assertCount(1, StubTransport::$events);
        $this->assertNotNull(StubTransport::$events[0]->getProfileChunk());
    }

    /**
     * @requires extension excimer
     */
    public function testInitStopsProfilerForUnfinishedRootSpansOfTheDiscardedContext(): void
    {
        self::initWithProfileLifecycleTrace();

        $profiler = Profiles::getInstance()->continuousProfiler();

        MyTraceLightSdk::startContext();
        MyTraceLightSdk::getCurrentHub()->startTransaction(TransactionContext::make());

        $this->assertTrue($profiler->isRunning());

        MyTraceLightSdk::init();

        $this->assertFalse($profiler->isRunning());
    }

    /**
     * @requires extension excimer
     */
    public function testEndContextKeepsProfilerRunningForRootSpansOfOtherContexts(): void
    {
        self::initWithProfileLifecycleTrace();

        $profiler = Profiles::getInstance()->continuousProfiler();
        $transaction = MyTraceLightSdk::getCurrentHub()->startTransaction(TransactionContext::make());

        MyTraceLightSdk::startContext();
        MyTraceLightSdk::getCurrentHub()->startTransaction(TransactionContext::make());
        MyTraceLightSdk::endContext();

        $this->assertTrue($profiler->isRunning());

        $transaction->finish();

        $this->assertFalse($profiler->isRunning());
    }

    /**
     * @requires extension excimer
     */
    public function testEndContextKeepsProfilerRunningWhileAnotherExecutionSharesTheContext(): void
    {
        $storage = new StubRuntimeContextStorage();
        MyTraceLightSdk::setRuntimeContextStorage($storage);

        self::initWithProfileLifecycleTrace();

        $profiler = Profiles::getInstance()->continuousProfiler();

        MyTraceLightSdk::startContext();
        MyTraceLightSdk::getCurrentHub()->startTransaction(TransactionContext::make());

        // A child coroutine of the request shares its context and ends first
        $storage->share('child');
        $storage->switchTo('child');

        MyTraceLightSdk::endContext();

        $this->assertTrue($profiler->isRunning());

        $storage->switchTo('default');

        MyTraceLightSdk::endContext();

        $this->assertFalse($profiler->isRunning());
    }

    /**
     * @requires extension excimer
     */
    public function testWithContextKeepsProfilerRunningWhileAnotherExecutionSharesTheContext(): void
    {
        $storage = new StubRuntimeContextStorage();
        MyTraceLightSdk::setRuntimeContextStorage($storage);

        self::initWithProfileLifecycleTrace();

        $profiler = Profiles::getInstance()->continuousProfiler();

        MyTraceLightSdk::withContext(static function () use ($storage): void {
            MyTraceLightSdk::getCurrentHub()->startTransaction(TransactionContext::make());

            // A detached child coroutine shares the context and outlives the callback
            $storage->share('child');
        });

        $this->assertTrue($profiler->isRunning());

        $storage->switchTo('child');

        MyTraceLightSdk::endContext();

        $this->assertFalse($profiler->isRunning());
    }

    /**
     * @requires extension excimer
     */
    public function testEndContextCapturesTheProfileChunksCompletedWhileSampling(): void
    {
        StubTransport::$events = [];

        MyTraceLightSdk::init()->bindClient(new Client(new Options(['profile_session_sample_rate' => 1.0]), StubTransport::getInstance()));

        $profiler = new ContinuousProfiler(5);
        $previousProfiler = self::replaceContinuousProfiler($profiler);

        try {
            $profiler->start();

            MyTraceLightSdk::startContext();

            self::busyWait(0.2);

            $this->assertSame([], StubTransport::$events);

            MyTraceLightSdk::endContext();

            $this->assertTrue($profiler->isRunning());
            $this->assertGreaterThanOrEqual(2, \count(StubTransport::$events));
        } finally {
            $profiler->stop();

            self::replaceContinuousProfiler($previousProfiler);
        }
    }

    public function testFlushFlushesClientTransport(): void
    {
        /** @var ClientInterface&MockObject $client */
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->once())
            ->method('flush')
            ->with(null)
            ->willReturn(new Result(ResultStatus::success()));

        MyTraceLightSdk::init()->bindClient($client);

        MyTraceLightSdk::flush();
    }

    /**
     * @dataProvider cancellationCallbackDataProvider
     */
    public function testCancellationPropagatesFromSdkCallbacks(?string $option, callable $capture): void
    {
        $cancellation = new \RuntimeException('Request canceled');
        MyTraceLightSdk::setCancellationDetector(static function (\Throwable $exception) use ($cancellation): bool {
            return $exception === $cancellation;
        });
        $cancel = static function () use ($cancellation): void {
            throw $cancellation;
        };
        $options = ['traces_sample_rate' => 1.0];
        if ($option !== null) {
            $options[$option] = $cancel;
        }
        $hub = MyTraceLightSdk::init();
        $hub->bindClient(new Client(new Options($options), StubTransport::getInstance()));

        try {
            $capture($hub, $cancel);
            $this->fail('Expected the cancellation to propagate.');
        } catch (\RuntimeException $exception) {
            $this->assertSame($cancellation, $exception);
        }
    }

    public static function cancellationCallbackDataProvider(): \Generator
    {
        yield 'breadcrumb' => ['before_breadcrumb', static function (HubInterface $hub): void {
            $hub->addBreadcrumb(new Breadcrumb(Breadcrumb::LEVEL_INFO, Breadcrumb::TYPE_DEFAULT, 'test'));
        }];

        $startTransaction = static function (HubInterface $hub): void {
            $hub->startTransaction(TransactionContext::make());
        };
        yield 'trace sampler' => ['traces_sampler', $startTransaction];
        yield 'profile sampler' => ['profiles_sampler', $startTransaction];

        yield 'event processor' => [null, static function (HubInterface $hub, callable $cancel): void {
            $hub->pushScope()->addEventProcessor($cancel);
            $hub->captureEvent(Event::createEvent());
        }];
        yield 'user resolver' => [null, static function (HubInterface $hub, callable $cancel): void {
            $hub->pushScope()->setUserResolver($cancel);
            $hub->captureEvent(Event::createEvent());
        }];
        yield 'log' => ['before_send_log', static function (): void {
            Logs::getInstance()->info('message');
        }];
        yield 'metric' => ['before_send_metric', static function (): void {
            TraceMetrics::getInstance()->count('counter', 1);
        }];
    }

    public function testEndContextReleasesTheContextWhenFlushingIsCanceled(): void
    {
        $cancellation = new \RuntimeException('Request canceled');
        MyTraceLightSdk::setCancellationDetector(static function (\Throwable $exception) use ($cancellation): bool {
            return $exception === $cancellation;
        });

        $client = $this->createMock(ClientInterface::class);
        $client->method('getOptions')->willReturn(new Options());
        $client->expects($this->once())->method('flush')->willThrowException($cancellation);
        $hub = MyTraceLightSdk::init();
        $hub->bindClient($client);
        MyTraceLightSdk::startContext();

        try {
            MyTraceLightSdk::endContext();
            $this->fail('Expected the cancellation to propagate.');
        } catch (\RuntimeException $exception) {
            $this->assertSame($cancellation, $exception);
        }

        $this->assertSame($hub, MyTraceLightSdk::getCurrentHub());
    }

    public function testEndContextFlushesResourcesIndependently(): void
    {
        StubLogger::$logs = [];

        /** @var ClientInterface&MockObject $client */
        $client = $this->createMock(ClientInterface::class);
        $client->expects($this->atLeastOnce())
            ->method('getOptions')
            ->willReturn(new Options(['logger' => StubLogger::getInstance()]));
        $client->expects($this->exactly(2))
            ->method('captureEvent')
            ->willReturnCallback(static function (Event $event): void {
                throw new \RuntimeException('Failed capturing ' . (string) $event->getType());
            });
        $client->expects($this->once())
            ->method('flush')
            ->willThrowException(new \RuntimeException('Failed flushing transport'));

        MyTraceLightSdk::init()->bindClient($client);
        MyTraceLightSdk::startContext();

        Logs::getInstance()->info('log');
        TraceMetrics::getInstance()->count('metric', 1);

        MyTraceLightSdk::endContext();

        $errors = array_filter(StubLogger::$logs, static function (array $log): bool {
            return $log['level'] === 'error';
        });

        $this->assertSame([
            'Failed to flush logs while ending a runtime context.',
            'Failed to flush trace metrics while ending a runtime context.',
            'Failed to flush the client transport while ending a runtime context.',
        ], array_column($errors, 'message'));
    }

    public function testWithContextReturnsCallbackResultAndRestoresGlobalHub(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();
        $callbackHub = null;

        $result = MyTraceLightSdk::withContext(static function () use (&$callbackHub): string {
            $callbackHub = MyTraceLightSdk::getCurrentHub();

            return 'ok';
        });

        $this->assertSame('ok', $result);
        $this->assertNotNull($callbackHub);
        $this->assertNotSame($globalHub, $callbackHub);
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testNestedWithContextReusesOuterContext(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();
        $outerHub = null;
        $innerHub = null;
        $outerContextId = null;
        $innerContextId = null;

        MyTraceLightSdk::withContext(function () use (&$outerHub, &$innerHub, &$outerContextId, &$innerContextId, $globalHub): void {
            $outerHub = MyTraceLightSdk::getCurrentHub();
            $outerContextId = MyTraceLightSdk::getCurrentRuntimeContext()->getId();

            MyTraceLightSdk::getCurrentHub()->configureScope(static function (Scope $scope): void {
                $scope->setTag('outer', 'yes');
            });

            MyTraceLightSdk::withContext(static function () use (&$innerHub, &$innerContextId): void {
                $innerHub = MyTraceLightSdk::getCurrentHub();
                $innerContextId = MyTraceLightSdk::getCurrentRuntimeContext()->getId();
            });

            $event = Event::createEvent();

            MyTraceLightSdk::getCurrentHub()->configureScope(static function (Scope $scope) use (&$event): void {
                $event = $scope->applyToEvent($event);
            });

            $this->assertNotSame($globalHub, MyTraceLightSdk::getCurrentHub());
            $this->assertSame('yes', $event->getTags()['outer'] ?? null);
            $this->assertSame($outerContextId, MyTraceLightSdk::getCurrentRuntimeContext()->getId());
        });

        $this->assertNotNull($outerHub);
        $this->assertNotNull($innerHub);
        $this->assertNotNull($outerContextId);
        $this->assertNotNull($innerContextId);
        $this->assertSame($outerHub, $innerHub);
        $this->assertSame($outerContextId, $innerContextId);
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    public function testWithContextEndsContextWhenCallbackThrows(): void
    {
        MyTraceLightSdk::init();

        $globalHub = MyTraceLightSdk::getCurrentHub();
        $callbackHub = null;

        try {
            MyTraceLightSdk::withContext(static function () use (&$callbackHub): void {
                $callbackHub = MyTraceLightSdk::getCurrentHub();

                throw new \RuntimeException('boom');
            });

            $this->fail('The callback exception should be rethrown.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('boom', $exception->getMessage());
        }

        $this->assertNotNull($callbackHub);
        $this->assertNotSame($globalHub, $callbackHub);
        $this->assertSame($globalHub, MyTraceLightSdk::getCurrentHub());
    }

    private function getCurrentScopeTraceparent(): string
    {
        $traceparent = '';

        MyTraceLightSdk::getCurrentHub()->configureScope(static function (Scope $scope) use (&$traceparent): void {
            $traceparent = $scope->getPropagationContext()->toTraceparent();
        });

        return $traceparent;
    }

    private function getCurrentScopeTag(string $key): ?string
    {
        $value = null;

        MyTraceLightSdk::getCurrentHub()->configureScope(static function (Scope $scope) use ($key, &$value): void {
            $event = $scope->applyToEvent(Event::createEvent());
            $value = $event !== null ? $event->getTags()[$key] ?? null : null;
        });

        return $value;
    }

    private static function initWithProfileLifecycleTrace(): void
    {
        MyTraceLightSdk::init()->bindClient(new Client(new Options([
            'traces_sample_rate' => 1.0,
            'profile_lifecycle' => 'trace',
            'profile_session_sample_rate' => 1.0,
        ]), StubTransport::getInstance()));
    }

    /**
     * Replaces the continuous profiler of the SDK, so that a test can complete chunks quickly, and
     * returns the previous one.
     */
    private static function replaceContinuousProfiler(ContinuousProfiler $continuousProfiler): ContinuousProfiler
    {
        $profiles = Profiles::getInstance();
        $previousContinuousProfiler = $profiles->continuousProfiler();

        $reflectionProperty = new \ReflectionProperty(Profiles::class, 'continuousProfiler');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue($profiles, $continuousProfiler);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        return $previousContinuousProfiler;
    }

    private static function busyWait(float $seconds): void
    {
        $end = microtime(true) + $seconds;

        while (microtime(true) < $end) {
            // Burn CPU so that Excimer collects samples
        }
    }
}
