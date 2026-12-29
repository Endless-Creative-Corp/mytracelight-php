<?php

declare(strict_types=1);

namespace MyTraceLight\Tests\Serializer;

use PHPUnit\Framework\TestCase;
use MyTraceLight\Attachment\Attachment;
use MyTraceLight\Breadcrumb;
use MyTraceLight\CheckIn;
use MyTraceLight\CheckInStatus;
use MyTraceLight\Client;
use MyTraceLight\ClientReport\DiscardedEvent;
use MyTraceLight\Context\OsContext;
use MyTraceLight\Context\RuntimeContext;
use MyTraceLight\Event;
use MyTraceLight\EventId;
use MyTraceLight\ExceptionDataBag;
use MyTraceLight\ExceptionMechanism;
use MyTraceLight\Frame;
use MyTraceLight\Logs\Log;
use MyTraceLight\Logs\LogLevel;
use MyTraceLight\Metrics\Types\CounterMetric;
use MyTraceLight\Metrics\Types\DistributionMetric;
use MyTraceLight\Metrics\Types\GaugeMetric;
use MyTraceLight\MonitorConfig;
use MyTraceLight\MonitorSchedule;
use MyTraceLight\Options;
use MyTraceLight\Profiling\Profile;
use MyTraceLight\Profiling\ProfileChunk;
use MyTraceLight\Profiling\ProfileData;
use MyTraceLight\Profiling\ProfileFrame;
use MyTraceLight\Profiling\ProfileSample;
use MyTraceLight\MyTraceLightSdk;
use MyTraceLight\Serializer\PayloadSerializer;
use MyTraceLight\Severity;
use MyTraceLight\Stacktrace;
use MyTraceLight\Tests\ClientReport\ClientReportAssertions;
use MyTraceLight\Tests\StubTransport;
use MyTraceLight\Tests\TestUtil\ClockMock;
use MyTraceLight\Tracing\DynamicSamplingContext;
use MyTraceLight\Tracing\Span;
use MyTraceLight\Tracing\SpanId;
use MyTraceLight\Tracing\SpanStatus;
use MyTraceLight\Tracing\TraceId;
use MyTraceLight\Tracing\TransactionMetadata;
use MyTraceLight\Unit;
use MyTraceLight\UserDataBag;
use MyTraceLight\Util\MyTraceLightUid;

/**
 * @group time-sensitive
 */
final class PayloadSerializerTest extends TestCase
{
    use ClientReportAssertions;

    /**
     * @dataProvider serializeAsEnvelopeDataProvider
     */
    public function testSerializeAsEnvelope(Event $event, string $expectedResult): void
    {
        ClockMock::withClockMock(1597790835);

        $serializer = new PayloadSerializer(new Options([
            'dsn' => 'http://public@example.com/mytracelight/1',
        ]));

        $result = $serializer->serialize($event);

        $this->assertSame($expectedResult, $result);
    }

    public function testSerializeKeepsNumericContextNames(): void
    {
        $serializer = new PayloadSerializer(new Options([
            'dsn' => 'http://public@example.com/mytracelight/1',
        ]));

        foreach ([Event::createEvent(), Event::createTransaction()] as $event) {
            $event->setOsContext(new OsContext('Linux'));
            $event->setContext('404', ['foo' => 'bar']);

            $payload = json_decode(explode("\n", $serializer->serialize($event))[2], true);

            $this->assertSame(['os', '404'], array_map('strval', array_keys($payload['contexts'])));
            $this->assertSame(['foo' => 'bar'], $payload['contexts']['404']);
        }
    }

    public function testSerializeNumericTagsAndExtrasAsObjects(): void
    {
        $serializer = new PayloadSerializer(new Options([
            'dsn' => 'http://public@example.com/mytracelight/1',
        ]));

        foreach ([Event::createEvent(), Event::createTransaction()] as $event) {
            $event->setTag('0', 'zero');
            $event->setExtra(['0' => ['a', 'b']]);

            $payload = json_decode(explode("\n", $serializer->serialize($event))[2]);

            $this->assertSame('zero', $payload->tags->{'0'});
            $this->assertSame(['a', 'b'], $payload->extra->{'0'});
        }
    }

    public function testSerializeRecordsProfileWithNotEnoughSamplesOnce(): void
    {
        MyTraceLightSdk::init()->bindClient(new Client(new Options([
            'send_client_reports' => true,
        ]), StubTransport::getInstance()));

        $profile = new Profile();
        $profile->setExcimerLog([
            [
                'trace' => [
                    [
                        'file' => '/var/www/html/index.php',
                        'line' => 42,
                    ],
                ],
                'timestamp' => 0.001,
            ],
        ]);

        $event = Event::createTransaction();
        $event->setSdkMetadata('profile', $profile);

        $serializer = new PayloadSerializer(new Options([
            'dsn' => 'http://public@example.com/mytracelight/1',
        ]));

        // Serialize twice, like HttpTransport does when Spotlight is enabled
        $serializer->serialize($event);
        $serializer->serialize($event);

        $this->assertNull($event->getSdkMetadata('profile'));
        $this->assertClientReports(['profile' => ['insufficient_data' => 1]]);
    }

    public static function serializeAsEnvelopeDataProvider(): iterable
    {
        ClockMock::withClockMock(1597790835);

        $sdkVersion = Client::SDK_VERSION;

        yield [
            Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd')),
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
TEXT
            ,
        ];

        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setLevel(Severity::error());
        $event->setLogger('app.php');
        $event->setTransaction('/users/<username>/');
        $event->setServerName('foo.example.com');
        $event->setRelease('721e41770371db95eee98ca2707686226b993eda');
        $event->setEnvironment('production');
        $event->setFingerprint(['myrpc', 'POST', '/foo.bar']);
        $event->setModules(['my.module.name' => '1.0']);
        $event->setStartTimestamp(1597790835);
        $event->setBreadcrumb([
            new Breadcrumb(Breadcrumb::LEVEL_INFO, Breadcrumb::TYPE_USER, 'log'),
            new Breadcrumb(Breadcrumb::LEVEL_INFO, Breadcrumb::TYPE_NAVIGATION, 'log', null, ['from' => '/login', 'to' => '/dashboard']),
            new Breadcrumb(Breadcrumb::LEVEL_INFO, Breadcrumb::TYPE_DEFAULT, 'log', null, ['foo', 'bar']),
        ]);

        $event->setUser(UserDataBag::createFromArray([
            'id' => 'unique_id',
            'username' => 'my_user',
            'email' => 'foo@example.com',
            'ip_address' => '127.0.0.1',
            'segment' => 'my_segment',
        ]));

        $event->setTags([
            'ios_version' => '4.0',
            'context' => 'production',
        ]);

        $event->setExtra([
            'my_key' => 1,
            'some_other_value' => 'foo bar',
        ]);

        $event->setRequest([
            'method' => 'POST',
            'url' => 'http://absolute.uri/foo',
            'query_string' => 'query=foobar&page=2',
            'data' => [
                'foo' => 'bar',
            ],
            'cookies' => [
                'PHPSESSID' => '298zf09hf012fh2',
            ],
            'headers' => [
                'content-type' => 'text/html',
            ],
            'env' => [
                'REMOTE_ADDR' => '127.0.0.1',
            ],
        ]);

        $event->setOsContext(new OsContext(
            'Linux',
            '4.19.104-microsoft-standard',
            '#1 SMP Wed Feb 19 06:37:35 UTC 2020',
            'Linux 7944782cd697 4.19.104-microsoft-standard #1 SMP Wed Feb 19 06:37:35 UTC 2020 x86_64'
        ));

        $event->setRuntimeContext(new RuntimeContext(
            'php',
            '7.4.3',
            'cli'
        ));

        $event->setContext('electron', [
            'type' => 'runtime',
            'name' => 'Electron',
            'version' => '4.0',
        ]);

        $frame1 = new Frame(null, 'file/name.py', 3);
        $frame2 = new Frame('myfunction', 'file/name.py', 3, 'raw_function_name', 'absolute/file/name.py', ['my_var' => 'value'], false);
        $frame2->setContextLine('  raise ValueError()');
        $frame2->setPreContext([
            'def foo():',
            '  my_var = \'foo\'',
        ]);

        $frame2->setPostContext([
            '',
            'def main():',
        ]);

        $event->setExceptions([
            new ExceptionDataBag(new \Exception('initial exception')),
            new ExceptionDataBag(
                new \Exception('chained exception'),
                new Stacktrace([
                    $frame1,
                    $frame2,
                ]),
                new ExceptionMechanism(ExceptionMechanism::TYPE_GENERIC, true, ['code' => 123])
            ),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"start_timestamp":1597790835,"level":"error","logger":"app.php","transaction":"\/users\/<username>\/","server_name":"foo.example.com","release":"721e41770371db95eee98ca2707686226b993eda","environment":"production","fingerprint":["myrpc","POST","\/foo.bar"],"modules":{"my.module.name":"1.0"},"extra":{"my_key":1,"some_other_value":"foo bar"},"tags":{"ios_version":"4.0","context":"production"},"user":{"id":"unique_id","username":"my_user","email":"foo@example.com","ip_address":"127.0.0.1","segment":"my_segment"},"contexts":{"os":{"name":"Linux","version":"4.19.104-microsoft-standard","build":"#1 SMP Wed Feb 19 06:37:35 UTC 2020","kernel_version":"Linux 7944782cd697 4.19.104-microsoft-standard #1 SMP Wed Feb 19 06:37:35 UTC 2020 x86_64"},"runtime":{"name":"php","sapi":"cli","version":"7.4.3"},"electron":{"type":"runtime","name":"Electron","version":"4.0"}},"breadcrumbs":{"values":[{"type":"user","category":"log","level":"info","timestamp":1597790835},{"type":"navigation","category":"log","level":"info","timestamp":1597790835,"data":{"from":"\/login","to":"\/dashboard"}},{"type":"default","category":"log","level":"info","timestamp":1597790835,"data":{"0":"foo","1":"bar"}}]},"request":{"method":"POST","url":"http:\/\/absolute.uri\/foo","query_string":"query=foobar&page=2","data":{"foo":"bar"},"cookies":{"PHPSESSID":"298zf09hf012fh2"},"headers":{"content-type":"text\/html"},"env":{"REMOTE_ADDR":"127.0.0.1"}},"exception":{"values":[{"type":"Exception","value":"chained exception","stacktrace":{"frames":[{"filename":"file\/name.py","lineno":3,"in_app":true},{"filename":"file\/name.py","lineno":3,"in_app":false,"abs_path":"absolute\/file\/name.py","function":"myfunction","raw_function":"raw_function_name","pre_context":["def foo():","  my_var = 'foo'"],"context_line":"  raise ValueError()","post_context":["","def main():"],"vars":{"my_var":"value"}}]},"mechanism":{"type":"generic","handled":true,"data":{"code":123}}},{"type":"Exception","value":"initial exception"}]}}
TEXT
        ];

        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setMessage('My raw message with interpreted strings like this', []);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"message":"My raw message with interpreted strings like this"}
TEXT
            ,
        ];

        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setMessage('My raw message with interpreted strings like %s', ['this']);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"message":{"message":"My raw message with interpreted strings like %s","params":["this"],"formatted":"My raw message with interpreted strings like this"}}
TEXT
        ];

        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setMessage('My raw message with interpreted strings like %s', ['this'], 'My raw message with interpreted strings like that');

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"message":{"message":"My raw message with interpreted strings like %s","params":["this"],"formatted":"My raw message with interpreted strings like that"}}
TEXT
            ,
        ];

        $span1 = new Span();
        $span1->setSpanId(new SpanId('5dd538dc297544cc'));
        $span1->setTraceId(new TraceId('21160e9b836d479f81611368b2aa3d2c'));

        $span2 = new Span();
        $span2->setSpanId(new SpanId('b01b9f6349558cd1'));
        $span2->setParentSpanId(new SpanId('b0e6f15b45c36b12'));
        $span2->setTraceId(new TraceId('1e57b752bc6e4544bbaa246cd1d05dee'));
        $span2->setOp('http');
        $span2->setDescription('GET /sockjs-node/info');
        $span2->setStatus(SpanStatus::ok());
        $span2->setStartTimestamp(1597790835);
        $span2->setTags(['http.status_code' => '200']);
        $span2->setData([
            'url' => 'http://localhost:8080/sockjs-node/info?t=1588601703755',
            'status_code' => 200,
            'type' => 'xhr',
            'method' => 'GET',
        ]);

        $span2->finish(1598659060);

        $event = Event::createTransaction(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setSpans([$span1, $span2]);
        $event->setRelease('1.0.0');
        $event->setEnvironment('dev');
        $event->setTransaction('GET /');
        $event->setContext('trace', [
            'trace_id' => '21160e9b836d479f81611368b2aa3d2c',
            'span_id' => '5dd538dc297544cc',
        ]);
        $event->setRuntimeContext(new RuntimeContext(
            'php',
            '8.2.3',
            'cli'
        ));
        $event->setOsContext(new OsContext(
            'macOS',
            '13.2.1',
            '22D68',
            'Darwin Kernel Version 22.2.0',
            'aarch64'
        ));

        $excimerLog = [
            [
                'trace' => [
                    [
                        'file' => '/var/www/html/index.php',
                        'line' => 42,
                    ],
                ],
                'timestamp' => 0.001,
            ],
            [
                'trace' => [
                    [
                        'file' => '/var/www/html/index.php',
                        'line' => 42,
                    ],
                    [
                        'class' => 'Function',
                        'function' => 'doStuff',
                        'file' => '/var/www/html/function.php',
                        'line' => 84,
                    ],
                ],
                'timestamp' => 0.002,
            ],
        ];

        $profile = new Profile();
        // 2022-02-28T09:41:00Z
        $profile->setStartTimeStamp(1677573660.0000);
        $profile->setExcimerLog($excimerLog);
        $profile->setEventId($event->getId());

        $event->setSdkMetadata('profile', $profile);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"transaction","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"transaction":"GET \/","release":"1.0.0","environment":"dev","contexts":{"os":{"name":"macOS","version":"13.2.1","build":"22D68","kernel_version":"Darwin Kernel Version 22.2.0"},"runtime":{"name":"php","sapi":"cli","version":"8.2.3"},"trace":{"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"5dd538dc297544cc"}},"spans":[{"span_id":"5dd538dc297544cc","trace_id":"21160e9b836d479f81611368b2aa3d2c","start_timestamp":1597790835,"origin":"manual"},{"span_id":"b01b9f6349558cd1","trace_id":"1e57b752bc6e4544bbaa246cd1d05dee","start_timestamp":1597790835,"origin":"manual","parent_span_id":"b0e6f15b45c36b12","timestamp":1598659060,"status":"ok","description":"GET \/sockjs-node\/info","op":"http","data":{"url":"http:\/\/localhost:8080\/sockjs-node\/info?t=1588601703755","status_code":200,"type":"xhr","method":"GET"},"tags":{"http.status_code":"200"}}]}
{"type":"profile","content_type":"application\/json"}
{"device":{"architecture":"aarch64"},"event_id":"fc9442f5aef34234bb22b9a615e30ccd","os":{"name":"macOS","version":"13.2.1","build_number":"22D68"},"platform":"php","release":"1.0.0","environment":"dev","runtime":{"name":"php","sapi":"cli","version":"8.2.3"},"timestamp":"2023-02-28T08:41:00.000+00:00","transaction":{"id":"fc9442f5aef34234bb22b9a615e30ccd","name":"GET \/","trace_id":"21160e9b836d479f81611368b2aa3d2c","active_thread_id":"0"},"version":"1","profile":{"frames":[{"filename":"\/var\/www\/html\/index.php","abs_path":"\/var\/www\/html\/index.php","module":null,"function":"\/var\/www\/html\/index.php","lineno":42},{"filename":"\/var\/www\/html\/function.php","abs_path":"\/var\/www\/html\/function.php","module":"Function","function":"Function::doStuff","lineno":84}],"samples":[{"stack_id":0,"thread_id":"0","elapsed_since_start_ns":1000000},{"stack_id":1,"thread_id":"0","elapsed_since_start_ns":2000000}],"stacks":[[0],[0,1]]}}
TEXT
            ,
        ];

        $regularSpan = new Span();
        $regularSpan->setSpanId(new SpanId('b01b9f6349558cd1'));
        $regularSpan->setTraceId(new TraceId('21160e9b836d479f81611368b2aa3d2c'));
        $regularSpan->setParentSpanId(new SpanId('5dd538dc297544cc'));
        $regularSpan->setOp('http.client');
        $regularSpan->setDescription('GET https://api.example.com/models');
        $regularSpan->setStatus(SpanStatus::ok());
        $regularSpan->setStartTimestamp(1597790836);
        $regularSpan->setData([
            'url' => 'https://api.example.com/models',
            'method' => 'GET',
        ]);
        $regularSpan->setTags(['http.status_code' => '200']);
        $regularSpan->finish(1597790836.25);

        $genAiSpan1 = new Span();
        $genAiSpan1->setSpanId(new SpanId('a01b9f6349558cd1'));
        $genAiSpan1->setTraceId(new TraceId('21160e9b836d479f81611368b2aa3d2c'));
        $genAiSpan1->setParentSpanId(new SpanId('b01b9f6349558cd1'));
        $genAiSpan1->setOp('gen_ai.chat');
        $genAiSpan1->setDescription('chat.completions create');
        $genAiSpan1->setStatus(SpanStatus::ok());
        $genAiSpan1->setStartTimestamp(1597790836.5);
        $genAiSpan1->setOrigin('auto.ai.openai');
        $genAiSpan1->setTags([
            'ai.provider' => 'openai',
            'ai.operation' => 'chat',
        ]);
        $genAiSpan1->setData([
            'gen_ai.request.model' => 'gpt-4o-mini',
            'gen_ai.response.streaming' => true,
            'gen_ai.usage.input_tokens' => 12,
            'gen_ai.request.temperature' => 0.7,
        ]);
        $genAiSpan1->finish(1597790837.25);

        $genAiSpan2 = new Span();
        $genAiSpan2->setSpanId(new SpanId('a01b9f6349558cd2'));
        $genAiSpan2->setTraceId(new TraceId('21160e9b836d479f81611368b2aa3d2c'));
        $genAiSpan2->setParentSpanId(new SpanId('a01b9f6349558cd1'));
        $genAiSpan2->setOp('gen_ai.embeddings');
        $genAiSpan2->setDescription('embeddings create');
        $genAiSpan2->setStatus(SpanStatus::internalError());
        $genAiSpan2->setStartTimestamp(1597790837.5);
        $genAiSpan2->setData([
            'gen_ai.request.model' => 'text-embedding-3-small',
            'gen_ai.usage.input_tokens' => 7,
        ]);
        $genAiSpan2->finish(1597790838);

        $event = Event::createTransaction(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setSpans([$regularSpan, $genAiSpan1, $genAiSpan2]);
        $event->setTransaction('POST /ai/chat');
        $event->setContext('trace', [
            'trace_id' => '21160e9b836d479f81611368b2aa3d2c',
            'span_id' => '5dd538dc297544cc',
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"transaction","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"transaction":"POST \/ai\/chat","contexts":{"trace":{"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"5dd538dc297544cc"}},"spans":[{"span_id":"b01b9f6349558cd1","trace_id":"21160e9b836d479f81611368b2aa3d2c","start_timestamp":1597790836,"origin":"manual","parent_span_id":"5dd538dc297544cc","timestamp":1597790836.25,"status":"ok","description":"GET https:\/\/api.example.com\/models","op":"http.client","data":{"url":"https:\/\/api.example.com\/models","method":"GET"},"tags":{"http.status_code":"200"}}]}
{"type":"span","item_count":2,"content_type":"application\/vnd.mytracelight.items.span.v2+json"}
{"items":[{"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"a01b9f6349558cd1","name":"chat.completions create","is_segment":false,"start_timestamp":1597790836.5,"attributes":{"mytracelight.op":{"type":"string","value":"gen_ai.chat"},"mytracelight.origin":{"type":"string","value":"auto.ai.openai"},"mytracelight.segment.name":{"type":"string","value":"POST \/ai\/chat"},"mytracelight.sdk.name":{"type":"string","value":"mytracelight.php"},"mytracelight.sdk.version":{"type":"string","value":"$sdkVersion"},"mytracelight.segment.id":{"type":"string","value":"5dd538dc297544cc"},"ai.provider":{"type":"string","value":"openai"},"ai.operation":{"type":"string","value":"chat"},"gen_ai.request.model":{"type":"string","value":"gpt-4o-mini"},"gen_ai.response.streaming":{"type":"boolean","value":true},"gen_ai.usage.input_tokens":{"type":"integer","value":12},"gen_ai.request.temperature":{"type":"double","value":0.7}},"status":"ok","end_timestamp":1597790837.25,"parent_span_id":"b01b9f6349558cd1"},{"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"a01b9f6349558cd2","name":"embeddings create","is_segment":false,"start_timestamp":1597790837.5,"attributes":{"mytracelight.op":{"type":"string","value":"gen_ai.embeddings"},"mytracelight.origin":{"type":"string","value":"manual"},"mytracelight.segment.name":{"type":"string","value":"POST \/ai\/chat"},"mytracelight.sdk.name":{"type":"string","value":"mytracelight.php"},"mytracelight.sdk.version":{"type":"string","value":"$sdkVersion"},"mytracelight.segment.id":{"type":"string","value":"5dd538dc297544cc"},"gen_ai.request.model":{"type":"string","value":"text-embedding-3-small"},"gen_ai.usage.input_tokens":{"type":"integer","value":7}},"status":"error","end_timestamp":1597790838,"parent_span_id":"a01b9f6349558cd1"}],"version":2}
TEXT
            ,
        ];

        $event = Event::createTransaction(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setSdkMetadata('dynamic_sampling_context', DynamicSamplingContext::fromHeader('mytracelight-public_key=public,mytracelight-trace_id=d49d9bf66f13450b81f65bc51cf49c03,mytracelight-sample_rate=1'));
        $event->setSdkMetadata('transaction_metadata', new TransactionMetadata());

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd","trace":{"public_key":"public","trace_id":"d49d9bf66f13450b81f65bc51cf49c03","sample_rate":"1"}}
{"type":"transaction","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"spans":[],"transaction_info":{"source":"custom"}}
TEXT
            ,
        ];

        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setStacktrace(new Stacktrace([new Frame(null, '', 0)]));

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"stacktrace":{"frames":[{"filename":"","lineno":0,"in_app":true}]}}
TEXT
            ,
        ];

        $checkinId = MyTraceLightUid::generate();
        $checkIn = new CheckIn(
            'my-monitor',
            CheckInStatus::ok(),
            $checkinId,
            '1.0.0',
            'dev',
            10
        );

        $event = Event::createCheckIn(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setCheckIn($checkIn);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"check_in","content_type":"application\/json"}
{"check_in_id":"$checkinId","monitor_slug":"my-monitor","status":"ok","duration":10,"release":"1.0.0","environment":"dev"}
TEXT
            ,
        ];

        $checkinId = MyTraceLightUid::generate();
        $checkIn = new CheckIn(
            'my-monitor',
            CheckInStatus::inProgress(),
            $checkinId
        );

        $event = Event::createCheckIn(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setCheckIn($checkIn);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"check_in","content_type":"application\/json"}
{"check_in_id":"$checkinId","monitor_slug":"my-monitor","status":"in_progress","duration":null,"release":"","environment":"production"}
TEXT
            ,
        ];

        $checkinId = MyTraceLightUid::generate();
        $checkIn = new CheckIn(
            'my-monitor',
            CheckInStatus::ok(),
            $checkinId,
            '1.0.0',
            'dev',
            10,
            new MonitorConfig(
                MonitorSchedule::crontab('0 0 * * *'),
                10,
                12,
                'Europe/Amsterdam',
                5,
                10
            )
        );

        $event = Event::createCheckIn(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setCheckIn($checkIn);
        $event->setContext('trace', [
            'trace_id' => '21160e9b836d479f81611368b2aa3d2c',
            'span_id' => '5dd538dc297544cc',
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"check_in","content_type":"application\/json"}
{"check_in_id":"$checkinId","monitor_slug":"my-monitor","status":"ok","duration":10,"release":"1.0.0","environment":"dev","monitor_config":{"schedule":{"type":"crontab","value":"0 0 * * *","unit":""},"checkin_margin":10,"max_runtime":12,"timezone":"Europe\/Amsterdam","failure_issue_threshold":5,"recovery_threshold":10},"contexts":{"trace":{"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"5dd538dc297544cc"}}}
TEXT
            ,
        ];

        $event = Event::createLogs(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setLogs([
            (new Log(ClockMock::microtime(true), '21160e9b836d479f81611368b2aa3d2c', LogLevel::info(), 'A log message'))
                ->setAttribute('foo', 'bar'),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"log","item_count":1,"content_type":"application\/vnd.mytracelight.items.log+json"}
{"items":[{"timestamp":1597790835,"trace_id":"21160e9b836d479f81611368b2aa3d2c","level":"info","body":"A log message","attributes":{"foo":{"type":"string","value":"bar"}}}]}
TEXT
            ,
        ];

        $event = Event::createLogs(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setLogs([
            new Log(ClockMock::microtime(true), '21160e9b836d479f81611368b2aa3d2c', LogLevel::info(), 'A log message'),
            (new Log(ClockMock::microtime(true), '21160e9b836d479f81611368b2aa3d2c', LogLevel::info(), 'A log message'))
                ->setAttribute('0', 'zero'),
        ]);

        yield 'Log attributes are an object when empty or named 0' => [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"log","item_count":2,"content_type":"application\/vnd.mytracelight.items.log+json"}
{"items":[{"timestamp":1597790835,"trace_id":"21160e9b836d479f81611368b2aa3d2c","level":"info","body":"A log message","attributes":{}},{"timestamp":1597790835,"trace_id":"21160e9b836d479f81611368b2aa3d2c","level":"info","body":"A log message","attributes":{"0":{"type":"string","value":"zero"}}}]}
TEXT
            ,
        ];

        $event = Event::createMetrics(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setMetrics([
            new CounterMetric('test-counter', 5, new TraceId('21160e9b836d479f81611368b2aa3d2c'), new SpanId('d051f34163cd45fb'), [], 1597790835.0, Unit::bit()),
        ]);

        yield 'Metric attributes are an object when empty' => [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"trace_metric","item_count":1,"content_type":"application\/vnd.mytracelight.items.trace-metric+json"}
{"items":[{"timestamp":1597790835,"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"d051f34163cd45fb","name":"test-counter","value":5,"unit":"bit","type":"counter","attributes":{}}]}
TEXT
        ];

        $event = Event::createMetrics(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setMetrics([
            new CounterMetric('test-counter', 5, new TraceId('21160e9b836d479f81611368b2aa3d2c'), new SpanId('d051f34163cd45fb'), ['foo' => 'bar'], 1597790835.0, Unit::bit()),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"trace_metric","item_count":1,"content_type":"application\/vnd.mytracelight.items.trace-metric+json"}
{"items":[{"timestamp":1597790835,"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"d051f34163cd45fb","name":"test-counter","value":5,"unit":"bit","type":"counter","attributes":{"foo":{"type":"string","value":"bar"}}}]}
TEXT
        ];

        $event = Event::createMetrics(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setMetrics([
            new GaugeMetric('test-gauge', 5, new TraceId('21160e9b836d479f81611368b2aa3d2c'), new SpanId('d051f34163cd45fb'), ['foo' => 'bar'], ClockMock::microtime(true), Unit::second()),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"trace_metric","item_count":1,"content_type":"application\/vnd.mytracelight.items.trace-metric+json"}
{"items":[{"timestamp":1597790835,"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"d051f34163cd45fb","name":"test-gauge","value":5,"unit":"second","type":"gauge","attributes":{"foo":{"type":"string","value":"bar"}}}]}
TEXT
        ];

        $event = Event::createMetrics(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setMetrics([
            new DistributionMetric('test-distribution', 5, new TraceId('21160e9b836d479f81611368b2aa3d2c'), new SpanId('d051f34163cd45fb'), ['foo' => 'bar'], ClockMock::microtime(true), Unit::day()),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"trace_metric","item_count":1,"content_type":"application\/vnd.mytracelight.items.trace-metric+json"}
{"items":[{"timestamp":1597790835,"trace_id":"21160e9b836d479f81611368b2aa3d2c","span_id":"d051f34163cd45fb","name":"test-distribution","value":5,"unit":"day","type":"distribution","attributes":{"foo":{"type":"string","value":"bar"}}}]}
TEXT
        ];

        $profileChunk = new ProfileChunk('71bba98d90b545c39f2ae73f702d7ef4', 1677573660.0, new ProfileData(
            [new ProfileFrame('/var/www/html/index.php', '/var/www/html/index.php', '/var/www/html/index.php', null, 42)],
            [[0]],
            [
                new ProfileSample(0, 0.25),
                new ProfileSample(0, 0.5),
            ]
        ));
        $chunkId = $profileChunk->getChunkId();

        $event = Event::createProfileChunk(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setRelease('1.0.0');
        $event->setProfileChunk($profileChunk);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"profile_chunk","platform":"php","content_type":"application\/json"}
{"version":"2","profiler_id":"71bba98d90b545c39f2ae73f702d7ef4","chunk_id":"$chunkId","platform":"php","environment":"production","client_sdk":{"name":"mytracelight.php","version":"$sdkVersion"},"profile":{"frames":[{"filename":"\/var\/www\/html\/index.php","abs_path":"\/var\/www\/html\/index.php","module":null,"function":"\/var\/www\/html\/index.php","lineno":42}],"samples":[{"stack_id":0,"thread_id":"0","timestamp":1677573660.25},{"stack_id":0,"thread_id":"0","timestamp":1677573660.5}],"stacks":[[0]],"thread_metadata":{"0":{"name":"main"}}},"release":"1.0.0"}
TEXT
            ,
        ];

        $event = Event::createClientReport();

        yield [
            $event,
            <<<TEXT
{}
{"type":"client_report"}
{"timestamp":1597790835,"discarded_events":[]}
TEXT
            ,
        ];

        $event = Event::createClientReport();
        $event->setClientReports([
            new DiscardedEvent('log_item', 'buffer_overflow', 1),
            new DiscardedEvent('log_byte', 'buffer_overflow', 256),
        ]);

        yield [
            $event,
            <<<TEXT
{}
{"type":"client_report"}
{"timestamp":1597790835,"discarded_events":[{"category":"log_item","reason":"buffer_overflow","quantity":1},{"category":"log_byte","reason":"buffer_overflow","quantity":256}]}
TEXT
            ,
        ];

        $event = Event::createClientReport();
        $event->setClientReports([
            new DiscardedEvent('error', 'before_send', 10),
            new DiscardedEvent('profile', 'internal_sdk_error', 50),
        ]);

        yield [
            $event,
            <<<TEXT
{}
{"type":"client_report"}
{"timestamp":1597790835,"discarded_events":[{"category":"error","reason":"before_send","quantity":10},{"category":"profile","reason":"internal_sdk_error","quantity":50}]}
TEXT
            ,
        ];

        // Test in memory attachment
        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setAttachments([
            Attachment::fromBytes('test.attachment', 'This is a test attachment stored in memory'),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"attachment","filename":"test.attachment","content_type":"application\/octet-stream","attachment_type":"event.attachment","length":42}
This is a test attachment stored in memory
TEXT
            ,
        ];

        // Test file based attachment
        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setAttachments([
            Attachment::fromFile(realpath(__DIR__ . '/../data/attachment.txt')),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
{"type":"attachment","filename":"attachment.txt","content_type":"application\/octet-stream","attachment_type":"event.attachment","length":50}
This is an attachment that is stored on the disk!

TEXT
            ,
        ];

        // Test if the file does not exist or is not readable or anything similar.
        $event = Event::createEvent(new EventId('fc9442f5aef34234bb22b9a615e30ccd'));
        $event->setAttachments([
            Attachment::fromFile('does not exist'),
        ]);

        yield [
            $event,
            <<<TEXT
{"sent_at":"2020-08-18T22:47:15Z","dsn":"http:\/\/public@example.com\/mytracelight\/1","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]},"event_id":"fc9442f5aef34234bb22b9a615e30ccd"}
{"type":"event","content_type":"application\/json"}
{"timestamp":1597790835,"platform":"php","sdk":{"name":"mytracelight.php","version":"$sdkVersion","packages":[{"name":"composer:mytracelight\/mytracelight","version":"$sdkVersion"}]}}
TEXT
            ,
        ];
    }
}
