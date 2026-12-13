<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Tracing;

use PHPUnit\Framework\TestCase;
use MyTraceLight\Tracing\SamplingContext;
use MyTraceLight\Tracing\TransactionContext;

final class SamplingContextTest extends TestCase
{
    public function testGetDefault(): void
    {
        $transactionContext = new TransactionContext(TransactionContext::DEFAULT_NAME, true);
        $samplingContext = SamplingContext::getDefault($transactionContext);

        $this->assertSame($transactionContext, $samplingContext->getTransactionContext());
        $this->assertSame($transactionContext->getParentSampled(), $samplingContext->getParentSampled());
    }
}
