<?php

declare(strict_types=1);

namespace MyTraceLight\Tests;

use PHPUnit\Runner\BeforeTestHook as BeforeTestHookInterface;
use MyTraceLight\ClientReport\ClientReportAggregator;
use MyTraceLight\Integration\IntegrationRegistry;
use MyTraceLight\Profiling\Profiles;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\State\Scope;

final class MyTraceLightSdkExtension implements BeforeTestHookInterface
{
    public function executeBeforeTest(string $test): void
    {
        $reflectionProperty = new \ReflectionProperty(MyTraceLightSdk::class, 'currentHub');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(null, null);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        $reflectionProperty = new \ReflectionProperty(MyTraceLightSdk::class, 'runtimeContextManager');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(null, null);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        $reflectionProperty = new \ReflectionProperty(MyTraceLightSdk::class, 'runtimeContextStorage');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(null, null);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        MyTraceLightSdk::setCancellationDetector(null);
        StubTransport::$events = [];

        $reflectionProperty = new \ReflectionProperty(Scope::class, 'globalEventProcessors');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(null, []);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        $reflectionProperty = new \ReflectionProperty(Scope::class, 'externalPropagationContextCallback');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(null, null);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        // A profiler left running by a previous test keeps sampling, so it is stopped before the profiling session is reset
        Profiles::getInstance()->continuousProfiler()->stop();

        $reflectionProperty = new \ReflectionProperty(Profiles::class, 'instance');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(null, null);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        $reflectionProperty = new \ReflectionProperty(IntegrationRegistry::class, 'integrations');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(IntegrationRegistry::getInstance(), []);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }

        $reflectionProperty = new \ReflectionProperty(ClientReportAggregator::class, 'instance');
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(true);
        }
        $reflectionProperty->setValue(null, null);
        if (\PHP_VERSION_ID < 80100) {
            $reflectionProperty->setAccessible(false);
        }
    }
}
