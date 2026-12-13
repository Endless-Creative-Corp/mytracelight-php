<?php

declare(strict_types=1);

namespace MyTraceLight\Profiling;

interface ProfilerInterface
{
    public function start(): void;

    public function stop(): void;

    public function getProfile(): ?Profile;
}
