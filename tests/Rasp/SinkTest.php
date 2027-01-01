<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Rasp;

use MyTraceLight\Rasp\Agent;
use MyTraceLight\Rasp\CommandAnalyzer;
use MyTraceLight\Rasp\Detection;
use MyTraceLight\Rasp\RaspBlockedException;

final class SinkTest extends RaspTestCase
{
    /**
     * @dataProvider sqlProvider
     */
    public function testCheckSql(string $query, string $sql, bool $isInjection): void
    {
        $detection = $this->runSink($query, static function (Agent $agent) use ($sql): void {
            $agent->checkSql($sql);
        });

        $this->assertSame($isInjection ? 'sqli.sink_structure' : null, $detection === null ? null : $detection->rule);
    }

    public static function sqlProvider(): array
    {
        return [
            'tautology in literal' => ['name=x%27%20OR%20%271%27%3D%271', "SELECT * FROM u WHERE name = 'x' OR '1'='1'", true],
            'numeric union' => ['id=1%20UNION%20SELECT%20pass%20FROM%20users', 'SELECT * FROM t WHERE id = 1 UNION SELECT pass FROM users', true],
            'stacked' => ['id=1;DROP%20TABLE%20t', 'SELECT * FROM t WHERE id = 1;DROP TABLE t', true],
            'comment' => ['u=admin%27--', "SELECT * FROM u WHERE user = 'admin'--' AND pw = 'x'", true],
            'numeric or' => ['id=5%20or%201%3D1', 'DELETE FROM t WHERE id = 5 or 1=1', true],
            'trimmed by the framework' => ['id=5%20or%201%3D1%20', 'DELETE FROM t WHERE id = 5 or 1=1', true],
            'escaped quote' => ['name=O%27Brien', "SELECT * FROM u WHERE name = 'O''Brien'", false],
            'backslash quote' => ['name=O%27Brien', "SELECT * FROM u WHERE name = 'O\\'Brien'", false],
            'parameterized' => ['name=x%27%20OR%20%271%27%3D%271', 'SELECT * FROM u WHERE name = $1', false],
            'inside literal' => ['q=a%20or%20b', "SELECT * FROM posts WHERE body LIKE '%a or b%'", false],
            'order by column list' => ['sort=created_at%20desc', 'SELECT * FROM t ORDER BY created_at desc', false],
            'in list' => ['ids=1,2,3', 'SELECT * FROM t WHERE id IN (1,2,3)', false],
            'dotted identifier' => ['col=t.name', 'SELECT t.name FROM t', false],
            'dollar quoted' => ['q=x%27%20or%20%271', "SELECT \$\$x' or '1\$\$", false],
            'in comment' => ['q=a%20or%20b', 'SELECT 1 /* a or b */', false],
            'unterminated tokens' => ['q=a%20b', "SELECT a b, 'x\\", false],
        ];
    }

    /**
     * @dataProvider commandProvider
     *
     * @param string[]|null $args
     */
    public function testCheckCommand(string $input, string $command, ?array $args, bool $isWindows, ?string $rule): void
    {
        $match = (new CommandAnalyzer($command, $args, $isWindows))->findInjection($input);

        $this->assertSame($rule, $match === null ? null : $match[0]);
    }

    public static function commandProvider(): array
    {
        return [
            'shell metacharacter' => ['8.8.8.8; cat /etc/passwd', 'sh', ['-c', 'ping -c 1 8.8.8.8; cat /etc/passwd'], false, 'cmdi.sink_shell'],
            'subshell in double quotes' => ['$(id)', 'bash', ['-c', 'echo "$(id)"'], false, 'cmdi.sink_shell'],
            'quote breakout' => ['x\';id;\'', 'sh', ['-c', 'echo \'x\';id;\'\''], false, 'cmdi.sink_shell'],
            'single quotes are safe' => ['a;b', 'sh', ['-c', 'echo \'a;b\''], false, null],
            'arguments are data' => ['8.8.8.8;id', 'ping', ['-c', '1', '8.8.8.8;id'], false, null],
            'program from input' => ['/bin/sh ', '/bin/sh ', [], false, 'cmdi.sink_binary'],
            'option injection' => ['--output=/etc/cron.d/x', 'curl', ['--output=/etc/cron.d/x', 'https://x'], false, 'cmdi.sink_argument'],
            'negative number' => ['-5', 'seq', ['-5', '5'], false, null],
            'command line' => ['x; id', 'ls x; id', null, false, 'cmdi.sink_shell'],
            'command line, escapeshellarg' => ['it\'s; id', 'ls \'it\'\\\'\'s; id\'', null, false, null],
            'whole command line' => ['ls -l', 'ls -l', null, false, 'cmdi.sink_binary'],
            'command line on Windows' => ['x&whoami', 'dir x&whoami', null, true, 'cmdi.sink_shell'],
            'ampersand' => ['a.txt & whoami', 'C:\\Windows\\System32\\cmd.exe', ['/c', 'type a.txt & whoami'], true, 'cmdi.sink_shell'],
            'pipe' => ['a|b', 'cmd', ['/C', 'type a|b'], true, 'cmdi.sink_shell'],
            'caret' => ['a^b', 'cmd.exe', ['/c', 'echo a^b'], true, 'cmdi.sink_shell'],
            'variable' => ['%USERPROFILE%', 'cmd.exe', ['/c', 'type "%USERPROFILE%"'], true, 'cmdi.sink_shell'],
            'redirect' => ['x>out.txt', 'cmd.exe', ['/c', 'echo x>out.txt'], true, 'cmdi.sink_shell'],
            'cmd quote breakout' => ['a" & whoami "', 'cmd.exe', ['/c', 'type "a" & whoami ""'], true, 'cmdi.sink_shell'],
            'quoted ampersand is data' => ['a & b.txt', 'cmd.exe', ['/c', 'type "a & b.txt"'], true, null],
            'semicolon is not a separator' => ['a;b.txt', 'cmd.exe', ['/c', 'type a;b.txt'], true, null],
            'dollar and backtick are data' => ['$(id)`x`', 'cmd.exe', ['/c', 'echo $(id)`x`'], true, null],
            'escape before the input' => ['a&b', 'cmd.exe', ['/c', 'echo pre^ a&b'], true, 'cmdi.sink_shell'],
            'batch file' => ['x&whoami', 'C:\\scripts\\run.bat', ['x&whoami'], true, 'cmdi.sink_shell'],
            'quoted in batch file' => ['x&whoami', 'run.cmd', ['"x&whoami"'], true, null],
            'posix shell on Windows' => ['a;id', 'sh', ['-c', 'echo a;id'], true, 'cmdi.sink_shell'],
            'batch file elsewhere' => ['x&whoami', 'run.bat', ['x&whoami'], false, null],
            'cmd elsewhere' => ['a;b', 'cmd', ['/c', 'type a;b'], false, 'cmdi.sink_shell'],
        ];
    }

    public function testCheckCommandBlocks(): void
    {
        $detection = $this->runSink('host=x%3B%20id%7Ca', static function (Agent $agent): void {
            $agent->checkCommand('sh', ['-c', 'ping x; id|a']);
        });

        $this->assertNotNull($detection);
        $this->assertSame(['cmdi.sink_shell', 'exec', 'query', 'host'], [$detection->rule, $detection->sink, $detection->location, $detection->param]);
    }

    public function testCheckPath(): void
    {
        $agent = $this->createSinkAgent('name=..%2F..%2Fetc%2Fpasswd&ok=ok.txt&w=php%3A%2F%2Ffilter%2Fx');

        $this->assertSame('/srv/uploads/ok.txt', $agent->checkPath('ok.txt', '/srv/uploads'));
        $this->assertSame('/srv/uploads/ok.txt', $agent->checkPath('sub/../ok.txt', '/srv/uploads/'));
        $this->assertSame('/srv/uploads/etc/passwd', $agent->checkPath('/etc/passwd', '/srv/uploads'));
        $this->assertSame('../lib/a.php', $agent->checkPath('x/../../lib/./a.php'));

        $detection = self::catchDetection(static function () use ($agent): void {
            $agent->checkPath('../../etc/passwd', '/srv/uploads');
        });
        $this->assertNotNull($detection);
        $this->assertSame(['traversal.sink_escape', 'name', 'file'], [$detection->rule, $detection->param, $detection->sink]);

        foreach ([['a/../../outside', '/srv'], ['../../etc/passwd', null], ['php://filter/x', null]] as [$path, $base]) {
            $detection = self::catchDetection(static function () use ($agent, $path, $base): void {
                $agent->checkPath($path, $base);
            });
            $this->assertSame('traversal.sink_escape', $detection === null ? null : $detection->rule, $path);
        }

        $detection = self::catchDetection(static function () use ($agent): void {
            $agent->checkPath("ok.txt\0.png", '/srv');
        });
        $this->assertSame('traversal.sink_null_byte', $detection === null ? null : $detection->rule);
    }

    public function testCheckPathOnlyReportsInMonitorMode(): void
    {
        $this->assertSame('/srv/outside', $this->createAgent()->checkPath('../outside', '/srv/www'));
        $this->assertCount(1, $this->events);
    }

    /**
     * @dataProvider urlProvider
     */
    public function testCheckUrl(string $input, string $url, ?string $rule): void
    {
        $detection = $this->runSink('url=' . rawurlencode($input), static function (Agent $agent) use ($url): void {
            $agent->checkUrl($url);
        });

        $this->assertSame($rule, $detection === null ? null : $detection->rule);
    }

    public static function urlProvider(): array
    {
        return [
            'loopback' => ['http://127.0.0.1:8080/x', 'http://127.0.0.1:8080/x', 'ssrf.sink_internal'],
            'local name' => ['http://localhost/x', 'http://localhost/x', 'ssrf.sink_internal'],
            'integer address' => ['http://2130706433/', 'http://2130706433/', 'ssrf.sink_internal'],
            'IPv6' => ['http://[::1]:80/', 'http://[::1]:80/', 'ssrf.sink_internal'],
            'metadata' => ['http://169.254.169.254/latest', 'http://169.254.169.254/latest', 'ssrf.sink_metadata'],
            'metadata name' => ['metadata.google.internal', 'http://metadata.google.internal/x', 'ssrf.sink_metadata'],
            'without scheme' => ['10.0.0.1/x', '10.0.0.1/x', 'ssrf.sink_internal'],
            'credentials' => ['http://example.com@10.0.0.1/', 'http://example.com@10.0.0.1/', 'ssrf.sink_internal'],
            'backslash' => ['http://example.com\\@10.0.0.1/', 'http://example.com\\@10.0.0.1/', 'ssrf.sink_internal'],
            'more slashes' => ['http:///10.0.0.1/', 'http:///10.0.0.1/', 'ssrf.sink_internal'],
            'fullwidth host' => ["http://\u{FF11}0.0.0.1/", "http://\u{FF11}0.0.0.1/", 'ssrf.sink_internal'],
            'name that resolves inside' => ['http://internal.example/x', 'http://internal.example/x', 'ssrf.sink_internal'],
            'name that resolves to metadata' => ['http://metadata.example/x', 'http://metadata.example/x', 'ssrf.sink_metadata'],
            'local file' => ['file:///etc/passwd', 'file:///etc/passwd', 'ssrf.sink_internal'],
            'public name' => ['http://public.example/x', 'http://public.example/x', null],
            'own internal call' => ['hello world', 'http://127.0.0.1/x', null],
            'input in the query' => ['hello world', 'http://api.internal/?q=hello%20world', null],
        ];
    }

    public function testEveryUrlIsCheckedWithTheAlwaysPolicy(): void
    {
        $agent = $this->createSinkAgent('', ['ssrf' => 'always']);

        $this->assertNotNull(self::catchDetection(static function () use ($agent): void {
            $agent->checkUrl('http://127.0.0.1/x');
        }));
        $this->assertNull(self::catchDetection(static function () use ($agent): void {
            $agent->checkUrl('https://public.example/x');
        }));
    }

    public function testMonitorModeReportsWithoutThrowing(): void
    {
        $agent = $this->createAgent(['disabled_rules' => ['sqli.tautology']]);
        $this->inspect($agent, 'POST', '/t', 'application/json', '{"filter":{"name":"x\' OR \'1\'=\'1"}}');
        $agent->checkSql("SELECT * FROM u WHERE name = 'x' OR '1'='1'");

        $this->assertCount(1, $this->events);
        $context = $this->events[0]->getContexts()['rasp'];
        $this->assertSame('sqli.sink_structure', $context['rule']);
        $this->assertSame('sql', $context['sink']);
        $this->assertSame('json', $context['location']);
        $this->assertSame('filter.name', $context['param']);
        $this->assertFalse($context['blocked']);
    }

    public function testAllowlistCoversSinksOnlyOnRequest(): void
    {
        $agent = $this->createSinkAgent('raw=1%20or%201%3D1&q=2%20or%202%3D2', ['allowlist' => [
            ['param' => 'query:raw', 'include_sinks' => true],
            ['param' => 'query:q'],
        ]]);
        $agent->checkSql('SELECT * FROM t WHERE a = 1 or 1=1');

        // The allowed input does not hide the other one.
        $detection = self::catchDetection(static function () use ($agent): void {
            $agent->checkSql('SELECT * FROM t WHERE a = 1 or 1=1 AND b = 2 or 2=2');
        });
        $this->assertSame('q', $detection === null ? null : $detection->param);
    }

    public function testFailureInACheckDoesNotBreakTheCall(): void
    {
        $agent = $this->createSinkAgent('url=http%3A%2F%2Fname.example%2F', ['host_resolver' => static function (): array {
            throw new \RuntimeException('DNS is down');
        }]);

        $agent->checkUrl('http://name.example/');
        $this->assertSame([], $this->events);
    }

    /**
     * @param array<string, mixed> $options
     */
    private function createSinkAgent(string $query, array $options = []): Agent
    {
        $inspectionRules = array_keys(array_filter(\MyTraceLight\Rasp\Rules::ALL, static function (array $rule): bool {
            return $rule[3] !== \MyTraceLight\Rasp\Rules::SCOPE_SINK;
        }));
        $agent = $this->createAgent($options + [
            'mode' => 'block',
            'disabled_rules' => $inspectionRules,
            'host_resolver' => static function (string $host): array {
                $addresses = ['internal.example' => ['93.184.216.34', '10.0.0.5'], 'metadata.example' => ['169.254.169.254']];

                return $addresses[$host] ?? ['93.184.216.34'];
            },
        ]);
        $this->inspect($agent, 'GET', '/t?' . $query);

        return $agent;
    }

    private function runSink(string $query, callable $sink): ?Detection
    {
        $agent = $this->createSinkAgent($query);

        return self::catchDetection(static function () use ($agent, $sink): void {
            $sink($agent);
        });
    }

    private static function catchDetection(callable $callback): ?Detection
    {
        try {
            $callback();
        } catch (RaspBlockedException $exception) {
            return $exception->getDetection();
        }

        return null;
    }
}
