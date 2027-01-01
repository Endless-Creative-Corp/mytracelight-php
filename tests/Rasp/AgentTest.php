<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Rasp;

use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Rasp\Agent;
use MyTraceLight\Rasp\Detection;
use MyTraceLight\Rasp\RaspBlockedException;
use MyTraceLight\Rasp\ReportLimiter;
use MyTraceLight\Rasp\Store\MemoryStore;
use MyTraceLight\Severity;
use MyTraceLight\Tests\StubRuntimeContextStorage;
use MyTraceLight\Tracing\TransactionContext;

final class AgentTest extends RaspTestCase
{
    public function testMonitorModeReports(): void
    {
        $agent = $this->createAgent();
        $detection = $this->inspect($agent, 'POST', '/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--', 'application/json', '{"comment":"hello"}', [
            'User-Agent' => 'sqlmap/1.7',
            'Authorization' => 'Bearer ${jndi:ldap://x/a}',
        ]);

        $this->assertNull($detection);

        $events = [];
        foreach ($this->events as $event) {
            $events[$event->getTags()['rasp.rule']] = $event;
        }

        $this->assertArrayHasKey('scanner.user_agent', $events);
        $this->assertArrayNotHasKey('jndi.lookup', $events);

        $event = $events['sqli.union_select'];
        $this->assertSame('1', $event->getTags()['mytracelight.rasp']);
        $this->assertSame('false', $event->getTags()['rasp.blocked']);
        $this->assertSame('POST /search', $event->getTransaction());
        $this->assertEquals(Severity::warning(), $event->getLevel());
        $this->assertSame('198.51.100.7', $event->getUser()->getIpAddress());

        $context = $event->getContexts()['rasp'];
        unset($context['sample']);
        $this->assertSame([
            'rule' => 'sqli.union_select',
            'category' => 'sqli',
            'severity' => 'high',
            'score' => 80,
            'blocked' => false,
            'mode' => 'monitor',
            'location' => 'query',
            'param' => 'q',
            'sink' => '',
            'route' => '/search',
            'method' => 'POST',
            'client_ip' => '198.51.100.7',
            'user_agent' => 'sqlmap/1.7',
            'suppressed' => 0,
        ], $context);
    }

    public function testBlockModeReturnsTheDetection(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'categories' => ['scanner' => 'monitor']]);
        $detection = $this->inspect($agent, 'POST', '/comments', 'application/x-www-form-urlencoded', 'text=%3Cscript%3Ealert(1)%3C%2Fscript%3E');

        $this->assertNotNull($detection);
        $this->assertSame((string) $this->events[0]->getId(), $detection->eventId);
        $this->assertTrue($this->events[0]->getContexts()['rasp']['blocked']);

        $this->assertNull($this->inspect($agent, 'GET', '/', '', '', ['User-Agent' => 'Nikto/2.5']));
        $this->assertCount(2, $this->events);

        $this->assertNull($this->inspect($agent, 'POST', '/users?page=2', 'application/json', '{"name":"Conan O\'Brien","bio":"I like SQL; see https://example.com"}', [
            'Cookie' => 'session=abc123; theme=dark',
        ]));
        $this->assertCount(2, $this->events);
    }

    public function testAllowlist(): void
    {
        $agent = $this->createAgent(['allowlist' => [
            ['route' => '/blog/*', 'param' => 'json:post.body', 'categories' => ['sqli', 'xss']],
            ['ip' => '10.0.0.0/8'],
            ['rules' => ['scanner.user_agent']],
            ['ip' => 'not an address'],
            [],
        ], 'client_ip_header' => 'X-Real-Ip']);
        $body = '{"post":{"body":"How to write SELECT * FROM users UNION SELECT 1 and <script>alert(1)</script>","title":"1 union select 2"}}';

        $this->inspect($agent, 'POST', '/blog/new', 'application/json', $body);
        $this->assertSame(['sqli.union_select@post.title'], $this->popRules());

        $this->inspect($agent, 'POST', '/blog/new', 'application/json', $body, ['X-Real-Ip' => '10.1.2.3']);
        $this->assertSame([], $this->popRules());

        $this->inspect($agent, 'POST', '/api/x', 'application/json', $body, ['User-Agent' => 'sqlmap/1.7']);
        $this->assertSame(['sqli.union_select@post.body', 'xss.script_tag@post.body'], $this->popRules());
    }

    public function testBodyLimit(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'max_body_bytes' => 16]);
        $payload = '<script>alert(1)</script>';

        $this->assertNull($this->inspect($agent, 'POST', '/', 'text/plain', str_repeat('a', 32) . $payload));
        $this->assertNotNull($this->inspect($agent, 'POST', '/', 'text/plain', $payload));
        $this->assertNull($this->inspect($agent, 'POST', '/', 'application/octet-stream', $payload));
        $this->assertNull($this->inspect($this->createAgent(['mode' => 'block', 'max_body_bytes' => -1]), 'POST', '/', 'text/plain', $payload));
    }

    public function testMultipartBody(): void
    {
        $detections = [];
        $agent = $this->createAgent(['on_detection' => static function (Detection $detection) use (&$detections): void {
            $detections[] = $detection->rule . '@' . $detection->location . ':' . $detection->param;
        }]);
        $body = "--b1\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n<script>x\r\n"
            . "--b1\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"../../etc/passwd\"\r\nContent-Type: text/plain\r\n\r\n1 union select 2\r\n--b1--\r\n";

        $this->inspect($agent, 'POST', '/upload', 'multipart/form-data; boundary=b1', $body);
        $this->assertSame(['xss.script_tag@form:title', 'traversal.sensitive_file@form:upload.filename'], $detections);

        // PHP parsed the body already.
        $detections = [];
        $agent->inspectParts(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/upload', 'CONTENT_TYPE' => 'multipart/form-data; boundary=b1'],
            [],
            null,
            static function (): string {
                return '';
            },
            ['post' => ['tags' => ['ok', '<script>x']]],
            [['upload', '../../etc/passwd']]
        );
        $this->assertSame(['xss.script_tag@form:post[tags][1]', 'traversal.sensitive_file@form:upload.filename'], $detections);
    }

    public function testReportsAreLimitedButDetectionsAreNot(): void
    {
        $detections = 0;
        $options = ['mode' => 'block', 'report_burst' => 3, 'reports_per_minute' => 1, 'dedupe_window' => 3600, 'on_detection' => static function () use (&$detections): void {
            ++$detections;
        }];

        // A new agent each time, as with a new PHP process.
        for ($i = 0; $i < 20; ++$i) {
            $this->assertNotNull($this->inspect($this->createAgent($options), 'GET', '/a?x=%3Cscript%3E'));
        }

        for ($i = 0; $i < 5; ++$i) {
            $this->assertNotNull($this->inspect($this->createAgent($options), 'GET', '/b?x=%3Cscript%3E'));
        }

        $this->assertSame(25, $detections);
        $this->assertCount(2, $this->events);
    }

    public function testReportLimiter(): void
    {
        $limiter = new ReportLimiter(new MemoryStore(), 'k', new \MyTraceLight\Rasp\Config(['report_burst' => 2, 'reports_per_minute' => 60, 'dedupe_window' => 1]));

        $this->assertSame(0, $limiter->acquire('a', 1000.0));
        $this->assertNull($limiter->acquire('a', 1000.0));
        $this->assertSame(0, $limiter->acquire('b', 1000.0));
        $this->assertNull($limiter->acquire('c', 1000.0));
        $this->assertSame(1, $limiter->acquire('a', 1002.0));
    }

    public function testSinksSeeOnlyTheCurrentRequest(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'disabled_rules' => ['sqli.tautology']]);
        $sql = "SELECT * FROM t WHERE name = 'x' or 'a'='a'";

        $this->inspect($agent, 'GET', '/first?name=x%27%20or%20%27a%27%3D%27a');
        $this->assertTrue($this->isBlocked($agent, $sql));

        $this->inspect($agent, 'GET', '/other?id=2');
        $this->assertFalse($this->isBlocked($agent, $sql));

        $this->inspect($agent, 'GET', '/first?name=x%27%20or%20%27a%27%3D%27a');
        $agent->endRequest();
        $this->assertFalse($this->isBlocked($agent, $sql));
    }

    public function testRequestsOfConcurrentExecutionsAreIsolated(): void
    {
        $storage = new StubRuntimeContextStorage();
        $hub = MyTraceLightSdk::getCurrentHub();
        MyTraceLightSdk::setRuntimeContextStorage($storage);
        MyTraceLightSdk::setCurrentHub($hub);
        $agent = $this->createAgent(['mode' => 'block', 'disabled_rules' => ['sqli.tautology']]);
        $sql = 'SELECT * FROM t WHERE id = 1 or 1=1';

        $storage->switchTo('one');
        MyTraceLightSdk::startContext();
        $this->inspect($agent, 'GET', '/?id=1%20or%201%3D1');

        $storage->switchTo('two');
        MyTraceLightSdk::startContext();
        $this->inspect($agent, 'GET', '/?id=2%20or%202%3D2');
        $this->assertFalse($this->isBlocked($agent, $sql));
        $agent->endRequest();

        $storage->switchTo('one');
        $this->assertTrue($this->isBlocked($agent, $sql));
    }

    public function testTransactionIsMarked(): void
    {
        $agent = $this->createAgent();

        foreach (['/t?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E' => true, '/t?id=42&q=blue%20shirt' => false] as $target => $isMarked) {
            $hub = MyTraceLightSdk::getCurrentHub();
            $transaction = $hub->startTransaction(new TransactionContext('GET /t'));
            $hub->setSpan($transaction);
            $this->inspect($agent, 'GET', $target);
            $transaction->finish();
            $hub->setSpan(null);

            $this->assertSame($isMarked, isset($transaction->getTags()[Agent::REPORTED_TAG]), $target);
        }

        $context = $this->events[0]->getContexts()['rasp'];
        $this->assertSame(1, preg_match('/^[0-9a-f]{32}$/', $context['trace_id']));
        $this->assertSame(1, preg_match('/^[0-9a-f]{16}$/', $context['span_id']));
    }

    public function testFailureLetsTheRequestThrough(): void
    {
        $agent = $this->createAgent(['mode' => 'block']);
        $detection = $agent->inspectParts(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/', 'CONTENT_TYPE' => 'text/plain'], [], null, static function (): string {
            throw new \RuntimeException('The body cannot be read');
        });

        $this->assertNull($detection);
    }

    public function testFailingCallbackDoesNotPreventBlocking(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'on_detection' => static function (): void {
            throw new \RuntimeException();
        }]);

        $this->assertNotNull($this->inspect($agent, 'GET', '/?q=%3Cscript%3E'));
    }

    public function testBlockingDoesNotNeedAClientNorAWritableCache(): void
    {
        MyTraceLightSdk::init();
        $agent = $this->createAgent(['mode' => 'block', 'cache_dir' => __FILE__]);

        $this->assertNotNull($this->inspect($agent, 'GET', '/?q=%3Cscript%3E'));
    }

    private function isBlocked(Agent $agent, string $sql): bool
    {
        try {
            $agent->checkSql($sql);
        } catch (RaspBlockedException $exception) {
            return true;
        }

        return false;
    }

    /**
     * @return string[]
     */
    private function popRules(): array
    {
        $rules = [];

        foreach ($this->events as $event) {
            $context = $event->getContexts()['rasp'];
            $rules[] = $context['rule'] . '@' . $context['param'];
        }

        $this->events = [];

        return $rules;
    }
}
