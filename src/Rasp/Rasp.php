<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Runtime protection. It inspects requests like a web application firewall inside the process, and checks what reaches
 * dangerous operations against the inputs of the current request.
 *
 *     \MyTraceLight\init(['dsn' => $dsn]);
 *     Rasp::init(['mode' => 'monitor', 'categories' => ['sqli' => 'block']]);
 *     Rasp::protect();
 *
 *     Rasp::checkSql($sql);
 *     $pdo->query($sql);
 */
final class Rasp
{
    /**
     * @var Agent|null
     */
    private static $agent;

    private function __construct()
    {
    }

    /**
     * Sets the agent the other methods use.
     *
     * @param Config|array<string, mixed> $config See {@see Config} for the options
     */
    public static function init($config = []): Agent
    {
        return self::$agent = new Agent($config instanceof Config ? $config : new Config($config));
    }

    /**
     * Returns the agent, which monitors every category when init() has not been called.
     */
    public static function getAgent(): Agent
    {
        return self::$agent ?? self::init();
    }

    /**
     * Inspects the current request. Call it at the top of the front controller, after init().
     *
     * When the request is blocked, this method sends the response and ends the script.
     *
     * @param bool $exit Pass false to return instead, e.g. in a worker loop
     *
     * @return bool Whether the request was blocked and the response has been sent
     */
    public static function protect(bool $exit = true): bool
    {
        $agent = self::getAgent();
        $detection = $agent->inspectGlobals();

        if ($detection === null) {
            return false;
        }

        BlockResponse::send($detection, $agent->getConfig()->getBlockStatus());

        if ($exit) {
            exit;
        }

        return true;
    }

    /**
     * Sends the block response when an exception comes from a blocked sink call.
     *
     * @return bool Whether the response has been sent
     */
    public static function sendBlockedResponse(\Throwable $exception): bool
    {
        $blocked = RaspBlockedException::findIn($exception);

        if ($blocked === null) {
            return false;
        }

        BlockResponse::send($blocked->getDetection(), self::getAgent()->getConfig()->getBlockStatus());

        return true;
    }

    /**
     * Forgets the inputs of the current request. Worker loops that use protect() call it after each request.
     */
    public static function endRequest(): void
    {
        self::getAgent()->endRequest();
    }

    /**
     * @see Agent::checkSql()
     *
     * @throws RaspBlockedException
     */
    public static function checkSql(string $query): void
    {
        self::getAgent()->checkSql($query);
    }

    /**
     * @param string[]|null $args
     *
     * @see Agent::checkCommand()
     *
     * @throws RaspBlockedException
     */
    public static function checkCommand(string $command, ?array $args = null): void
    {
        self::getAgent()->checkCommand($command, $args);
    }

    /**
     * @see Agent::checkPath()
     *
     * @throws RaspBlockedException
     */
    public static function checkPath(string $path, ?string $baseDirectory = null): string
    {
        return self::getAgent()->checkPath($path, $baseDirectory);
    }

    /**
     * @see Agent::checkUrl()
     *
     * @throws RaspBlockedException
     */
    public static function checkUrl(string $url): void
    {
        self::getAgent()->checkUrl($url);
    }
}
