<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * The rules, in the order they are evaluated.
 */
final class Rules
{
    /**
     * Path, query, form, JSON and text bodies, cookies and the headers of the "inspect_headers" option.
     *
     * @internal
     */
    public const SCOPE_INPUT = 0;

    /**
     * Input plus every header that holds no credentials.
     *
     * @internal
     */
    public const SCOPE_ANY_HEADER = 1;

    /**
     * The User-Agent header only.
     *
     * @internal
     */
    public const SCOPE_USER_AGENT = 2;

    /**
     * Raised by the sink checks, never by request inspection.
     *
     * @internal
     */
    public const SCOPE_SINK = 3;

    /**
     * Raised when a request uses a decoy, never by matching text.
     *
     * @internal
     */
    public const SCOPE_DECOY = 4;

    public const DECOY_PATH = 'decoy.path';

    public const DECOY_CREDENTIAL = 'decoy.credential';

    /**
     * Rule id => category, severity, score, scope.
     *
     * @internal
     */
    public const ALL = [
        'sqli.union_select' => [Category::SQLI, 'high', 80, self::SCOPE_INPUT],
        'sqli.tautology' => [Category::SQLI, 'high', 70, self::SCOPE_INPUT],
        'sqli.stacked_query' => [Category::SQLI, 'high', 85, self::SCOPE_INPUT],
        'sqli.time_based' => [Category::SQLI, 'high', 75, self::SCOPE_INPUT],
        'sqli.schema_probe' => [Category::SQLI, 'high', 75, self::SCOPE_INPUT],
        'sqli.comment_terminator' => [Category::SQLI, 'medium', 55, self::SCOPE_INPUT],
        'xss.script_tag' => [Category::XSS, 'high', 70, self::SCOPE_INPUT],
        'xss.event_handler' => [Category::XSS, 'high', 70, self::SCOPE_INPUT],
        'xss.javascript_uri' => [Category::XSS, 'medium', 55, self::SCOPE_INPUT],
        'xss.dom_sink' => [Category::XSS, 'medium', 50, self::SCOPE_INPUT],
        'xss.data_uri' => [Category::XSS, 'medium', 50, self::SCOPE_INPUT],
        'traversal.sensitive_file' => [Category::PATH_TRAVERSAL, 'high', 85, self::SCOPE_INPUT],
        'traversal.deep' => [Category::PATH_TRAVERSAL, 'medium', 50, self::SCOPE_INPUT],
        'traversal.null_byte' => [Category::PATH_TRAVERSAL, 'medium', 55, self::SCOPE_INPUT],
        'cmdi.shell_chain' => [Category::CMD_INJECTION, 'high', 80, self::SCOPE_INPUT],
        'cmdi.reverse_shell' => [Category::CMD_INJECTION, 'critical', 90, self::SCOPE_INPUT],
        'cmdi.shellshock' => [Category::CMD_INJECTION, 'critical', 90, self::SCOPE_ANY_HEADER],
        'ssrf.cloud_metadata' => [Category::SSRF, 'high', 80, self::SCOPE_INPUT],
        'ssrf.internal_target' => [Category::SSRF, 'medium', 60, self::SCOPE_INPUT],
        'ssrf.dangerous_scheme' => [Category::SSRF, 'medium', 60, self::SCOPE_INPUT],
        'jndi.lookup' => [Category::JNDI, 'critical', 95, self::SCOPE_ANY_HEADER],
        'ssti.expression' => [Category::TEMPLATE_INJECTION, 'high', 75, self::SCOPE_INPUT],
        'xxe.external_entity' => [Category::XXE, 'high', 80, self::SCOPE_INPUT],
        'scanner.user_agent' => [Category::SCANNER, 'low', 20, self::SCOPE_USER_AGENT],
        'sqli.sink_structure' => [Category::SQLI, 'critical', 95, self::SCOPE_SINK],
        'cmdi.sink_shell' => [Category::CMD_INJECTION, 'critical', 95, self::SCOPE_SINK],
        'cmdi.sink_binary' => [Category::CMD_INJECTION, 'high', 85, self::SCOPE_SINK],
        'cmdi.sink_argument' => [Category::CMD_INJECTION, 'medium', 60, self::SCOPE_SINK],
        'traversal.sink_escape' => [Category::PATH_TRAVERSAL, 'critical', 90, self::SCOPE_SINK],
        'traversal.sink_null_byte' => [Category::PATH_TRAVERSAL, 'high', 80, self::SCOPE_SINK],
        'ssrf.sink_internal' => [Category::SSRF, 'high', 85, self::SCOPE_SINK],
        'ssrf.sink_metadata' => [Category::SSRF, 'critical', 95, self::SCOPE_SINK],
        self::DECOY_PATH => [Category::DECOY, 'critical', 100, self::SCOPE_DECOY],
        self::DECOY_CREDENTIAL => [Category::DECOY, 'critical', 100, self::SCOPE_DECOY],
    ];

    private function __construct()
    {
    }

    /**
     * @return string[]
     */
    public static function ids(): array
    {
        return array_keys(self::ALL);
    }
}
