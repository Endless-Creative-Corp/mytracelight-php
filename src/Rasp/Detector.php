<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * The request inspection rules. They run on the output of {@see Normalizer::normalize()} and are kept narrow: a rule
 * needs syntax that ordinary text does not have (quote and operator, tag and handler, separator and command).
 *
 * The expressions start with a literal and use possessive or bounded quantifiers, so that matching time stays linear in
 * the length of the input. When PCRE fails anyway, the rule does not match.
 *
 * @internal
 */
final class Detector
{
    /**
     * Word boundaries. \b and \w depend on the locale.
     */
    private const B = '(?<![a-z0-9_])';

    private const E = '(?![a-z0-9_])';

    /**
     * Rule id => pairs of a literal the text must contain (or null) and an expression.
     */
    private const PATTERNS = [
        'sqli.union_select' => [
            ['union', '~' . self::B . 'union[ \n(]++(?:(?:all|distinct)' . self::E . '[ \n(]*+)?+select' . self::E . '~'],
        ],
        'sqli.stacked_query' => [
            [null, '~[;\'"][ \n]*+(?:drop|truncate|alter)[ \n]++(?:table|database|schema)' . self::E . '~'],
            [';', '~;[ \n]*+(?:shutdown' . self::E
                . '|insert[ \n]++into' . self::E
                . '|delete[ \n]++from' . self::E
                . '|update' . self::E . '[ \n]*+[a-z_][a-z0-9_]{0,29}+[ \n]++set' . self::E
                . '|exec(?=(?:ute)?+' . self::E . ')[ \n]*+[a-z( ]{0,7}?xp_)~'],
        ],
        'sqli.schema_probe' => [
            ['information_schema', '~information_schema[ \n]*+\.[ \n]*+(?:tables|columns|schemata|routines)' . self::E . '~'],
            ['from', '~' . self::B . 'from[ \n]++(?:mysql\.user|pg_shadow|pg_user|pg_authid|sqlite_master|sqlite_schema|sys\.sysobjects|sysobjects|all_tables)' . self::E . '~'],
            ['load_file', '~load_file[ \n]*+\(~'],
            ['into', '~' . self::B . 'into[ \n]++(?:outfile|dumpfile)' . self::E . '~'],
            ['@@', '~@@(?:version|datadir)~'],
        ],
        'xss.script_tag' => [
            ['script', '~<[ \n]*+(?:/[ \n]*+)?+script(?![a-z])~'],
        ],
        'xss.javascript_uri' => [
            ['javascript', '~javascript[ \n]*+:[ \n]*+(?:alert|prompt|confirm|eval|fetch|document\.|window\.|top\.|this\.|self\.|parent\.|location|atob|import\(|settimeout|setinterval|void|[\[(\'"`/])~'],
            ['vbscript', '~vbscript[ \n]*+:~'],
        ],
        'xss.dom_sink' => [
            ['document', '~document[ \n]*+\.[ \n]*+(?:(?:cookie|domain)' . self::E . '|write[ \n]*+\()~'],
            ['fromcharcode', '~\. *+fromcharcode[ \n]*+\(~'],
        ],
        'xss.data_uri' => [
            ['data:', '~data:(?:text/html|image/svg\+xml|application/x-javascript)~'],
        ],
        'traversal.deep' => [
            ['..', '~\.\.[/\\\\]\.\.[/\\\\]\.\.[/\\\\]|\.\.;[/\\\\]\.\.;[/\\\\]~'],
        ],
        'traversal.null_byte' => [
            ["\0", '~\x00~'],
        ],
        'cmdi.shell_chain' => [
            [null, '~(?:[;`]|\|{1,2}|&{1,2}|\$\()[ \n]*+(?:'
                . 'cat[ \n]++/(?:etc|proc)/'
                . '|id(?=\z|[;`)&])'
                . '|(?:whoami|ifconfig|ipconfig)' . self::E
                . '|uname[ \n]++-[a-z]'
                . '|(?:wget|curl)[ \n]++(?:-[^ ]{0,128}+[ \n]*+){0,16}+(?:https?|ftp)://'
                . '|(?:nc|ncat|netcat)[ \n]++-[a-z]'
                . '|(?:ba|z|da)?sh[ \n]++-[ci]' . self::E
                . '|(?:powershell|pwsh)[a-z0-9_.]*+[ \n]++-'
                . '|cmd(?:\.exe)?+[ \n]++/[ck]' . self::E
                . '|ping[ \n]++-[cn]' . self::E . '[ \n]*+[0-9]'
                . '|sleep[ \n]++[0-9]'
                . '|(?:python3?|perl|ruby|php|node)[ \n]++-[cer]' . self::E
                . '|rm[ \n]++-(?:rf|fr)' . self::E
                . ')~'],
        ],
        'cmdi.reverse_shell' => [
            ['/dev/', '~/dev/(?:tcp|udp)/[0-9]~'],
            ['ifs', '~\$\{ifs\}|\$ifs\$9~'],
            ['mkfifo', '~mkfifo[ \n]++/tmp/~'],
        ],
        'cmdi.shellshock' => [
            ['()', '~\(\)[ \n]*+\{[ \n]*+:?+[ \n]*+;[ \n]*+\}[ \n]*+;~'],
        ],
        'ssrf.cloud_metadata' => [
            [null, '~(?<![0-9])(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254|2852039166|0xa9fea9fe|0251\.0376\.0251\.0376|instance-data\.ec2\.internal)(?![0-9])~'],
        ],
        'ssrf.dangerous_scheme' => [
            [':', '~' . self::B . '(?:(?:gopher|dict|tftp|file|ldaps?|rmi|expect|phar)://|jar:(?:http|file)|netdoc:)~'],
        ],
        'xxe.external_entity' => [
            ['<!entity', '~<!entity[^>]{0,384}? (?:system|public)~'],
        ],
        'scanner.user_agent' => [
            [null, '~sqlmap|nikto|nmap scripting engine|masscan|zgrab|nuclei|wpscan|acunetix|netsparker|dirbuster|gobuster|feroxbuster|fuzz faster u fool|openvas|w3af|arachni|jaeles|commix|xsstrike|wfuzz|whatweb|havij|appscan|burpcollaborator|dirsearch|nessus|qualys|skipfish~'],
        ],
    ];

    private const SENSITIVE_FILES = '~(?:(?<![^=: \n.])|(?<=\A/)|(?<=[/=: \n.]/))(?:(?:etc/(?:passwd|shadow|group|hosts)'
        . '|proc/self/(?:environ|cmdline|maps)|windows/win\.ini|boot\.ini|\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)'
        . '|\.aws/credentials|\.git/config|web-inf/web\.xml|\.htpasswd)' . self::E . '|windows/system32/)~';

    private const OPERAND = '(\'[^\']{0,23}+(?:\'|\z)|"[^"]{0,23}+(?:"|\z)|[0-9]++|[a-z_][a-z0-9_]{0,29}+)';

    private const COMPARISON = '~\G' . self::OPERAND . '[ \n]*+(?>!=|<>|<=|>=|==|=|<|>|like' . self::E . ')[ \n]*+' . self::OPERAND . '~';

    private const TIME_CONTEXT = ['and', 'or', 'select', 'if', 'xor', 'then', 'else', 'when'];

    private const SSTI_JINJA = ['__', 'config', 'self.', 'request.', 'lipsum', 'cycler', 'joiner', 'namespace', '.constructor', '|attr', 'getattr', 'popen', 'subprocess', '_self.env', 'registerundefinedfiltercallback', 'range.constructor'];

    private const SSTI_EL = ['t(java', 'java.lang', 'runtime', 'getclass', 'forname', 'processbuilder', 'new java', '@java', 'freemarker'];

    private const SSTI_ERB = ['system', '`', 'exec', 'eval', 'popen', 'file.read', 'io.', 'runtime', '%x'];

    private function __construct()
    {
    }

    /**
     * Runs one rule.
     *
     * @return array{string, int, int}|null The text that matched with the start and the end of the match
     */
    public static function detect(string $rule, string $text): ?array
    {
        switch ($rule) {
            case 'jndi.lookup':
                return self::detectJndi($text);
            case 'sqli.tautology':
                $match = self::findTautology($text);
                break;
            case 'sqli.comment_terminator':
                $match = self::findCommentTerminator($text);
                break;
            case 'sqli.time_based':
                $match = self::findTimeBased($text);
                break;
            case 'xss.event_handler':
                $match = self::findEventHandler($text);
                break;
            case 'xss.javascript_uri':
                $match = self::findPattern($rule, $text) ?? self::findSrcdoc($text);
                break;
            case 'traversal.sensitive_file':
                $match = self::findSensitiveFile($text);
                break;
            case 'ssrf.internal_target':
                $match = self::findInternalTarget($text);
                break;
            case 'ssti.expression':
                $match = self::findTemplateExpression($text);
                break;
            default:
                $match = self::findPattern($rule, $text);
        }

        return $match === null ? null : [$text, $match[0], $match[1]];
    }

    /**
     * @return array{int, int}|null
     */
    private static function findPattern(string $rule, string $text): ?array
    {
        foreach (self::PATTERNS[$rule] ?? [] as [$literal, $pattern]) {
            if ($literal !== null && strpos($text, $literal) === false) {
                continue;
            }

            $match = self::find($pattern, $text);

            if ($match !== null) {
                return $match;
            }
        }

        return null;
    }

    /**
     * @return array{int, int}|null
     */
    private static function find(string $pattern, string $text, int $offset = 0): ?array
    {
        if (preg_match($pattern, $text, $match, \PREG_OFFSET_CAPTURE, $offset) !== 1) {
            return null;
        }

        return [$match[0][1], $match[0][1] + \strlen($match[0][0])];
    }

    /**
     * @return array{int, int}|null
     */
    private static function findTautology(string $text): ?array
    {
        $quoted = '~[\'")`][ \n]*+(?:(?:or|and|xor)' . self::E . '|\|\||&&)[ \n(]*+~';

        for ($offset = 0; ($match = self::find($quoted, $text, $offset)) !== null; $offset = $match[0] + 1) {
            $end = self::matchComparison($text, $match[1], false);

            if ($end !== null) {
                return [$match[0], $end];
            }
        }

        // Unquoted numeric context: `1 or 1=1`, `x or true--`.
        $unquoted = '~' . self::B . 'or[ \n]++(?:true' . self::E . '[ \n]*+(?=\z|--|[#;])|(?=[0-9]))~';

        for ($offset = 0; ($match = self::find($unquoted, $text, $offset)) !== null; $offset = $match[0] + 1) {
            if ($match[1] >= \strlen($text) || strpos('0123456789', $text[$match[1]]) === false) {
                return $match;
            }

            $end = self::matchComparison($text, $match[1], true);

            if ($end !== null) {
                return [$match[0], $end];
            }
        }

        return null;
    }

    /**
     * Returns the end of the comparison at the offset. Identifiers are only a test when both sides are the same (`x=x`).
     */
    private static function matchComparison(string $text, int $offset, bool $needsEqualOperands): ?int
    {
        if (preg_match(self::COMPARISON, $text, $match, 0, $offset) !== 1) {
            return null;
        }

        [$all, $left, $right] = $match;
        $isIdentifier = preg_match('~\A[a-z_]~', $left) === 1 || preg_match('~\A[a-z_]~', $right) === 1;

        if (($isIdentifier || $needsEqualOperands) && self::unquote($left) !== self::unquote($right)) {
            return null;
        }

        return $offset + \strlen($all);
    }

    private static function unquote(string $operand): string
    {
        if ($operand[0] !== '\'' && $operand[0] !== '"') {
            return $operand;
        }

        return \strlen($operand) > 1 && substr($operand, -1) === $operand[0] ? substr($operand, 1, -1) : substr($operand, 1);
    }

    /**
     * @return array{int, int}|null
     */
    private static function findCommentTerminator(string $text): ?array
    {
        $pattern = '~(?<=[a-z0-9_)])[\'"][ );]*+(?:--(?=\z|[ \n-])|#)~';
        $length = \strlen($text);

        for ($offset = 0; ($match = self::find($pattern, $text, $offset)) !== null; $offset = $match[0] + 1) {
            // A real terminator comments out the rest of the statement: little or nothing follows it.
            if ($length - $match[1] <= 16) {
                return [$match[0], $length];
            }
        }

        return null;
    }

    /**
     * @return array{int, int}|null
     */
    private static function findTimeBased(string $text): ?array
    {
        if (strpos($text, 'sleep') !== false) {
            for ($offset = 0; ($match = self::find('~sleep[ \n]*+\([ \n]*+[0-9]~', $text, $offset)) !== null; $offset = $match[0] + 1) {
                if (self::isSleepCall($text, $match[0])) {
                    return $match;
                }
            }
        }

        return self::find('~benchmark[ \n]*+\([ \n]*+[0-9]{4,}+[ \n]*+,~', $text)
            ?? self::find('~waitfor[ \n]++delay' . self::E . '[ \n]*+\'~', $text)
            ?? self::find('~dbms_pipe\.receive_message~', $text);
    }

    /**
     * Whether what precedes `sleep(5)` makes it SQL rather than prose.
     */
    private static function isSleepCall(string $text, int $start): bool
    {
        if ($start >= 3 && substr_compare($text, 'pg_', $start - 3, 3) === 0) {
            return true;
        }

        $i = $start - 1;

        if ($i >= 0 && preg_match('~[a-z0-9_]~', $text[$i]) === 1) {
            return false;
        }

        while ($i >= 0 && strpos(" (\n", $text[$i]) !== false) {
            --$i;
        }

        if ($i < 0 || strpos('\'";|,=', $text[$i]) !== false) {
            return true;
        }

        $tail = substr($text, max(0, $i - 7), min(8, $i + 1));

        return preg_match('~(?<![a-z])[a-z]++\z~', $tail, $match) === 1 && \in_array($match[0], self::TIME_CONTEXT, true);
    }

    /**
     * @return array{int, int}|null
     */
    private static function findEventHandler(string $text): ?array
    {
        if (strpos($text, '<') === false) {
            return null;
        }

        for ($offset = 0; ($match = self::find('~[ /"\'\n]on[a-z]{3,24}+[ \n]*+=~', $text, $offset)) !== null; $offset = $match[0] + 1) {
            // The handler must be inside a tag that is still open.
            $from = max(0, $match[0] - 1100);
            $before = substr($text, $from, $match[0] - $from);
            $closed = strrpos($before, '>');
            $tag = self::find('~<[a-z]~', $before, $closed === false ? 0 : $closed);

            if ($tag !== null) {
                return [$from + $tag[0], $match[1]];
            }
        }

        return null;
    }

    /**
     * @return array{int, int}|null
     */
    private static function findSrcdoc(string $text): ?array
    {
        $iframe = strpos($text, '<iframe');

        return $iframe === false ? null : self::find('~srcdoc[ \n]*+=~', $text, $iframe);
    }

    /**
     * @return array{int, int}|null
     */
    private static function findSensitiveFile(string $text): ?array
    {
        if (strpbrk($text, '/\\') === false && strpos($text, 'boot.ini') === false && strpos($text, '.htpasswd') === false) {
            return null;
        }

        return self::find(self::SENSITIVE_FILES, strtr($text, '\\', '/'));
    }

    /**
     * Matches when the whole value is a URL whose host is loopback, private, link-local or local.
     *
     * @return array{int, int}|null
     */
    private static function findInternalTarget(string $text): ?array
    {
        if (preg_match('~\A(?:[a-z0-9+.-]{1,12}:)?+//([^/?#\\\\ \n]++)[^ \n]*+[ \n]*+\z~', $text, $match, \PREG_OFFSET_CAPTURE) !== 1) {
            return null;
        }

        [$authority, $start] = $match[1];
        $at = strrpos($authority, '@');
        $host = self::stripPort($at === false ? $authority : substr($authority, $at + 1));

        if ($host === '' || HostClassifier::classify($host) === HostClassifier::PUBLIC_HOST) {
            return null;
        }

        return [0, $start + \strlen($authority)];
    }

    public static function stripPort(string $host): string
    {
        if ($host !== '' && $host[0] === '[') {
            return explode(']', substr($host, 1), 2)[0];
        }

        return substr_count($host, ':') === 1 ? explode(':', $host, 2)[0] : $host;
    }

    /**
     * @return array{string, int, int}|null
     */
    private static function detectJndi(string $text): ?array
    {
        if (strpos($text, '${') === false) {
            return null;
        }

        // Fold the lookups that only produce text (`${lower:j}`, `${::-n}`, `${env:X:-d}`), which hide `${jndi:`.
        for ($pass = 0; $pass < 6; ++$pass) {
            $resolved = preg_replace_callback('~\$\{([^}{$]*+)\}~', static function (array $match): string {
                return self::resolveLookup($match[1]) ?? $match[0];
            }, $text);

            if ($resolved === null || $resolved === $text) {
                break;
            }

            $text = $resolved;
        }

        $start = strpos($text, '${jndi:');

        return $start === false ? null : [$text, $start, $start + 7];
    }

    private static function resolveLookup(string $lookup): ?string
    {
        if (preg_match('~\A(?:lower|upper):(.*)\z~s', $lookup, $match) === 1 || preg_match('~\Adate:\'(.+)\'\z~s', $lookup, $match) === 1) {
            return $match[1];
        }

        $default = strpos($lookup, ':-');

        return $default === false ? null : substr($lookup, $default + 2);
    }

    /**
     * @return array{int, int}|null
     */
    private static function findTemplateExpression(string $text): ?array
    {
        return self::findExpression($text, '{{', '}}', 120, self::SSTI_JINJA)
            ?? self::findExpression($text, '{%', '%}', 120, self::SSTI_JINJA)
            ?? self::findExpression($text, '${', '}', 120, self::SSTI_EL, 'jndi')
            ?? self::findExpression($text, '#{', '}', 120, self::SSTI_EL)
            ?? self::findExpression($text, '*{', '}', 120, self::SSTI_EL)
            ?? self::findExpression($text, '<%', '%>', 200, self::SSTI_ERB)
            ?? self::find('~freemarker\.template\.utility\.execute|\?new\(~', $text);
    }

    /**
     * @param string[] $keywords
     *
     * @return array{int, int}|null
     */
    private static function findExpression(string $text, string $open, string $close, int $maxLength, array $keywords, ?string $ignoredPrefix = null): ?array
    {
        $closeAt = -1;

        for ($offset = 0; ($start = strpos($text, $open, $offset)) !== false; $offset = $start + 1) {
            $bodyAt = $start + \strlen($open);

            if ($closeAt < $bodyAt) {
                $closeAt = strpos($text, $close, $bodyAt);

                if ($closeAt === false) {
                    return null;
                }
            }

            if ($closeAt - $bodyAt > $maxLength) {
                continue;
            }

            $body = substr($text, $bodyAt, $closeAt - $bodyAt);

            if ($ignoredPrefix !== null && strpos(ltrim($body, ' '), $ignoredPrefix) === 0) {
                continue;
            }

            // `7*7` and `7 * '7'` are the usual probes.
            if (preg_match('~[0-9][ \'"]*+\*[ \'"]*+[0-9]~', $body) === 1 || str_replace($keywords, '', $body) !== $body) {
                return [$start, $closeAt + \strlen($close)];
            }
        }

        return null;
    }
}
