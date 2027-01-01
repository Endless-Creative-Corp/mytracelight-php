<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

use MyTraceLight\Rasp\Store\StoreInterface;

/**
 * Bounds the events sent: one per key in the dedupe window, and a token bucket overall.
 *
 * @internal
 */
final class ReportLimiter
{
    private const MAX_KEYS = 512;

    /**
     * @var StoreInterface
     */
    private $store;

    /**
     * @var string
     */
    private $storeKey;

    /**
     * @var float Tokens per second
     */
    private $rate;

    /**
     * @var float
     */
    private $burst;

    /**
     * @var float
     */
    private $window;

    public function __construct(StoreInterface $store, string $storeKey, Config $config)
    {
        $this->store = $store;
        $this->storeKey = $storeKey;
        $this->rate = $config->getReportsPerMinute() / 60;
        $this->burst = (float) $config->getReportBurst();
        $this->window = $config->getDedupeWindow();
    }

    /**
     * Returns the number of detections suppressed since the last event of this key, or null when this one must not be
     * reported.
     *
     * @param bool $isExempt Whether only the dedupe window applies
     */
    public function acquire(string $key, float $now, bool $isExempt = false): ?int
    {
        if ($this->rate < 0) {
            return 0;
        }

        $suppressed = null;
        $isStored = $this->store->update($this->storeKey, function (array $state) use ($key, $now, $isExempt, &$suppressed): array {
            $tokens = is_numeric($state['tokens'] ?? null) ? (float) $state['tokens'] : $this->burst;
            $last = is_numeric($state['last'] ?? null) ? (float) $state['last'] : $now;
            $tokens = min($this->burst, $tokens + max(0.0, $now - $last) * $this->rate);
            $seen = \is_array($state['seen'] ?? null) ? $state['seen'] : [];

            if (\count($seen) >= self::MAX_KEYS) {
                $seen = array_filter($seen, static function ($entry) use ($now): bool {
                    return \is_array($entry) && is_numeric($entry[0] ?? null) && $entry[0] > $now;
                });
                $seen = \count($seen) >= self::MAX_KEYS ? [] : $seen;
            }

            $hash = substr(hash('sha256', $key), 0, 16);
            $entry = \is_array($seen[$hash] ?? null) ? $seen[$hash] : [];
            $until = is_numeric($entry[0] ?? null) ? (float) $entry[0] : 0.0;
            $count = is_numeric($entry[1] ?? null) ? (int) $entry[1] : 0;

            // A window that ends later than it can comes from a clock that was set back.
            if (($now < $until && $until <= $now + $this->window) || ($tokens < 1 && !$isExempt)) {
                $seen[$hash] = [$until, $count + 1];
            } else {
                $tokens -= $isExempt ? 0 : 1;
                $suppressed = $count;
                $seen[$hash] = [$now + $this->window, 0];
            }

            return ['tokens' => $tokens, 'last' => $now, 'seen' => $seen];
        });

        if (!$isStored) {
            return $isExempt ? 0 : null;
        }

        return $suppressed;
    }
}
