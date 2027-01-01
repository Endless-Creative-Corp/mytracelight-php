<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Groups of rules. The values match the categories shown under Attacks in MyTraceLight.
 */
final class Category
{
    public const SQLI = 'sqli';

    public const XSS = 'xss';

    public const PATH_TRAVERSAL = 'path_traversal';

    public const CMD_INJECTION = 'cmd_injection';

    public const SSRF = 'ssrf';

    public const JNDI = 'jndi';

    public const TEMPLATE_INJECTION = 'template_injection';

    public const XXE = 'xxe';

    public const SCANNER = 'scanner';

    public const DECOY = 'decoy';

    public const ALL = [
        self::SQLI,
        self::XSS,
        self::PATH_TRAVERSAL,
        self::CMD_INJECTION,
        self::SSRF,
        self::JNDI,
        self::TEMPLATE_INJECTION,
        self::XXE,
        self::SCANNER,
        self::DECOY,
    ];

    private function __construct()
    {
    }
}
