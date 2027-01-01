<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * One rule hit.
 */
final class Detection
{
    /**
     * @var string Rule id
     */
    public $rule;

    /**
     * @var string One of the {@see Category} constants
     */
    public $category;

    /**
     * @var string low, medium, high or critical
     */
    public $severity;

    /**
     * @var int 0 to 100
     */
    public $score;

    /**
     * @var string query, path, header, cookie, form, json or body. For sink detections, the location of the input
     *             that reached the sink, or an empty string when none did
     */
    public $location = '';

    /**
     * @var string Name of the input
     */
    public $param = '';

    /**
     * @var string Redacted excerpt of the payload
     */
    public $sample = '';

    /**
     * @var string sql, exec, file or http for sink detections, an empty string for request inspection
     */
    public $sink = '';

    /**
     * @var string One of the {@see Mode} constants
     */
    public $mode = Mode::MONITOR;

    /**
     * @var bool
     */
    public $blocked = false;

    /**
     * @var string
     */
    public $method = '';

    /**
     * @var string
     */
    public $route = '';

    /**
     * @var string
     */
    public $clientIp = '';

    /**
     * @var string
     */
    public $userAgent = '';

    /**
     * @var string Id of the reported event, also returned to blocked clients as request_id
     */
    public $eventId = '';

    /**
     * @internal
     */
    public function __construct(string $rule, string $location, string $param, string $sample, string $sink, ?InspectedRequest $request)
    {
        [$this->category, $this->severity, $this->score] = Rules::ALL[$rule];
        $this->rule = $rule;
        $this->location = $location;
        $this->param = $param;
        $this->sample = $sample;
        $this->sink = $sink;

        if ($request !== null) {
            $this->method = $request->getMethod();
            $this->route = $request->getRoute();
            $this->clientIp = $request->getClientIp() ?? '';
            $this->userAgent = $request->getUserAgent();
        }
    }
}
