<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Rasp;

/**
 * Runs Rasp::protect() in a real server, where the superglobals, php://input and the shutdown functions are available.
 */
final class RaspServerTest extends RaspTestCase
{
    /**
     * @var resource[]
     */
    private $servers = [];

    protected function setUp(): void
    {
        parent::setUp();

        mkdir($this->cacheDir);
    }

    protected function tearDown(): void
    {
        foreach ($this->servers as $process) {
            proc_terminate($process);
            proc_close($process);
        }

        parent::tearDown();
    }

    public function testProtect(): void
    {
        $url = $this->startServer();

        [$status, , $body] = $this->request($url . '/?q=hello+world', [], '{"a":"O\'Brien"}', 'application/json');
        $this->assertSame([200, 'handled [] {"a":"O\'Brien"}'], [$status, $body]);

        [$status, $headers, $body] = $this->request($url . '/?q=%3Cscript%3E', ['X-Test-Mode: block']);
        $document = json_decode($body, true);
        $this->assertSame(403, $status);
        $this->assertSame(['error', 'request_id'], array_keys($document));
        $this->assertSame(1, preg_match('/^[0-9a-f]{32}$/', $document['request_id']));
        $this->assertStringContainsStringIgnoringCase("X-MyTraceLight-Request-Id: {$document['request_id']}\r\n", $headers);
        $this->assertStringContainsStringIgnoringCase("Content-Type: application/json\r\n", $headers);

        $this->assertSame(200, $this->request($url . '/?q=%3Cscript%3E')[0]);
        $this->assertSame(403, $this->request($url . '/', ['X-Test-Mode: block'], 'a[b]=%3Cscript%3E', 'application/x-www-form-urlencoded')[0]);
        $this->assertSame(403, $this->request($url . '/', ['X-Test-Mode: block'], '{"a":"<script>"}', 'application/json')[0]);
        $this->assertSame(403, $this->request($url . '/', ['X-Test-Mode: block', 'Cookie: a=%3Cscript%3E'])[0]);
        $this->assertSame(403, $this->request($url . '/', ['X-Test-Mode: block', 'X-Any: ${jndi:ldap://x/a}'])[0]);
        $this->assertSame(403, $this->request($url . '/..%2f..%2fetc%2fpasswd', ['X-Test-Mode: block'])[0]);

        $multipart = "--b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n%s\r\n--b--\r\n";
        $this->assertSame(403, $this->request($url . '/', ['X-Test-Mode: block'], \sprintf($multipart, '<script>'), 'multipart/form-data; boundary=b')[0]);
        $this->assertSame([200, 'handled {"c":"ok!"} '], $this->withoutHeaders($this->request($url . '/', ['X-Test-Mode: block'], \sprintf($multipart, 'ok!'), 'multipart/form-data; boundary=b')));

        // Only the sink check finds this one.
        $this->assertSame(403, $this->request($url . '/?id=1%20or%201%3D1', ['X-Test-Mode: block'])[0]);
        $this->assertSame(200, $this->request($url . '/?id=1%20or%201%3D1')[0]);
    }

    public function testRemoteConfig(): void
    {
        $api = $this->startServer();
        $app = $this->startServer();
        $dsn = str_replace('http://', 'http://pubkey@', $api) . '/42';
        $attack = $app . '/?q=%3Cscript%3E';
        $headers = ['X-Test-Dsn: ' . $dsn];
        file_put_contents($this->cacheDir . '/settings.txt', '{"mode":"block","categories":{"scanner":"off"}}');

        // The settings are requested after the first response, so that one still uses the local mode.
        $this->assertSame(200, $this->request($attack, $headers)[0]);
        $this->waitFor(function () use ($attack, $headers): bool {
            return $this->request($attack, $headers)[0] === 403;
        });
        $this->assertSame(200, $this->request($app . '/', array_merge($headers, ['User-Agent: sqlmap/1.7']))[0]);
        $this->assertSame(["/api/0/projects/acme/shop/rasp/config/ DSN {$dsn}"], $this->getApiRequests());

        // The API fails once the settings are due again: the last ones stay, and the next attempt waits.
        unlink($this->cacheDir . '/settings.txt');
        $this->makeDue();
        $this->assertSame(403, $this->request($attack, $headers)[0]);
        $this->waitFor(function (): bool {
            return \count($this->getApiRequests()) === 2 && ($this->readEntry()['failures'] ?? 0) === 1;
        });
        $this->assertSame(403, $this->request($attack, $headers)[0]);
        $this->assertCount(2, $this->getApiRequests());

        // Invalid settings are refused as a whole.
        file_put_contents($this->cacheDir . '/settings.txt', '{"mode":"panic"}');
        $this->makeDue();
        $this->request($attack, $headers);
        $this->waitFor(function (): bool {
            return ($this->readEntry()['failures'] ?? 0) === 2;
        });
        $this->assertGreaterThan(microtime(true) + 90, $this->readEntry()['next']);
        $this->assertSame(403, $this->request($attack, $headers)[0]);
    }

    public function testUnreachableServerKeepsTheLocalConfigAndIsNotAskedAgain(): void
    {
        $agent = $this->createAgent(['mode' => 'block', 'cache_dir' => $this->cacheDir . '/cache', 'remote' => ['org' => 'a', 'project' => 'b', 'dsn' => 'http://k@127.0.0.1:1/1', 'timeout' => 0.2]]);

        $start = microtime(true);
        $agent->refreshRemoteConfig();
        $this->assertLessThan(2.0, microtime(true) - $start);
        $this->assertSame(1, $this->readEntry()['failures']);

        $start = microtime(true);
        for ($i = 0; $i < 20; ++$i) {
            $agent->refreshRemoteConfigAfterResponse();
        }
        $this->assertLessThan(0.2, microtime(true) - $start);
        $this->assertSame(1, $this->readEntry()['failures']);
        $this->assertSame('block', $agent->getConfig()->getCategoryMode('sqli'));
    }

    public function testLongRunningProcessAppliesNewSettings(): void
    {
        $dsn = str_replace('http://', 'http://pubkey@', $this->startServer()) . '/42';
        file_put_contents($this->cacheDir . '/settings.txt', '{"categories":{"xss":"block"},"disabledRules":["xss.dom_sink"],"ssrf":"always","maxBodyBytes":-1,"allowlist":[{"route":"/cms/*","categories":["xss"]}]}');
        $agent = $this->createAgent(['categories' => ['sqli' => 'block'], 'cache_dir' => $this->cacheDir . '/cache', 'remote' => ['org' => 'acme', 'project' => 'shop', 'dsn' => $dsn, 'timeout' => 5]]);

        $this->assertNull($this->inspect($agent, 'GET', '/?q=%3Cscript%3E'));
        $agent->refreshRemoteConfigAfterResponse();
        $this->assertNotNull($this->inspect($agent, 'GET', '/?q=%3Cscript%3E'));
        $this->assertNull($this->inspect($agent, 'GET', '/cms/x?q=%3Cscript%3E'));

        $config = $agent->getConfig();
        $this->assertSame('block', $config->getCategoryMode('sqli'));
        $this->assertSame('off', $config->getRuleMode('xss.dom_sink'));
        $this->assertTrue($config->checksEveryUrl());
        $this->assertSame(-1, $config->getMaxBodyBytes());
    }

    private function startServer(): string
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $address = stream_socket_get_name($socket, false);
        fclose($socket);

        $command = \sprintf('"%s" -d display_errors=stderr -S %s "%s"', \PHP_BINARY, $address, __DIR__ . '/server.php');
        $ini = php_ini_loaded_file();

        if (\is_string($ini)) {
            $command = str_replace('" -d ', '" -c "' . $ini . '" -d ', $command);
        }

        $log = $this->cacheDir . '/server.log';
        $process = proc_open($command, [1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, null, ['RASP_TEST_DIR' => $this->cacheDir] + getenv(), ['bypass_shell' => true]);
        $this->servers[] = $process;

        $this->waitFor(static function () use ($address): bool {
            $connection = @stream_socket_client('tcp://' . $address, $code, $message, 0.2);

            return $connection !== false && fclose($connection);
        });

        return 'http://' . $address;
    }

    /**
     * @param string[] $headers
     *
     * @return array{int, string, string}
     */
    private function request(string $url, array $headers = [], ?string $body = null, string $contentType = ''): array
    {
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            \CURLOPT_RETURNTRANSFER => true,
            \CURLOPT_HEADER => true,
            \CURLOPT_TIMEOUT => 10,
            \CURLOPT_HTTPHEADER => $body === null ? $headers : array_merge($headers, ['Content-Type: ' . $contentType]),
        ] + ($body === null ? [] : [\CURLOPT_POSTFIELDS => $body]));
        $response = curl_exec($curl);
        $this->assertIsString($response, curl_error($curl));
        $headerSize = curl_getinfo($curl, \CURLINFO_HEADER_SIZE);

        return [curl_getinfo($curl, \CURLINFO_HTTP_CODE), substr($response, 0, $headerSize), (string) substr($response, $headerSize)];
    }

    /**
     * @param array{int, string, string} $response
     *
     * @return array{int, string}
     */
    private function withoutHeaders(array $response): array
    {
        return [$response[0], $response[2]];
    }

    private function waitFor(callable $condition): void
    {
        for ($i = 0; $i < 100; ++$i) {
            if ($condition()) {
                return;
            }

            usleep(50000);
        }

        $this->fail('The condition was not met in time: ' . @file_get_contents($this->cacheDir . '/server.log'));
    }

    /**
     * @return string[]
     */
    private function getApiRequests(): array
    {
        return file($this->cacheDir . '/requests.log', \FILE_IGNORE_NEW_LINES);
    }

    private function getEntryPath(): string
    {
        return glob($this->cacheDir . '/cache/*/config-*.json')[0];
    }

    /**
     * @return array<string, mixed>
     */
    private function readEntry(): array
    {
        return json_decode((string) file_get_contents($this->getEntryPath()), true);
    }

    private function makeDue(): void
    {
        file_put_contents($this->getEntryPath(), json_encode(['next' => 0] + $this->readEntry()));
    }
}
