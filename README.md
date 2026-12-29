# MyTraceLight SDK for PHP

The MyTraceLight PHP SDK tracks errors and exceptions that happen during the
execution of your application and sends them, together with performance traces,
to [MyTraceLight](https://mytracelight.my.id).

## Getting started

### Install

Install the SDK using [Composer](https://getcomposer.org/).

```bash
composer require mytracelight/mytracelight
```

### Configuration

Initialize the SDK as early as possible in your application.

```php
\MyTraceLight\init(['dsn' => '___PUBLIC_DSN___' ]);
```

The DSN can also be provided with the `MYTRACELIGHT_DSN` environment variable
(`MYTRACELIGHT_RELEASE` and `MYTRACELIGHT_ENVIRONMENT` work the same way).

### Usage

```php
try {
    thisFunctionThrows(); // -> throw new \Exception('foo bar');
} catch (\Exception $exception) {
    \MyTraceLight\captureException($exception);
}
```

## Integrations

- [Laravel](https://github.com/Endless-Creative-Corp/mytracelight-laravel)
- [Symfony](https://github.com/Endless-Creative-Corp/mytracelight-symfony)

## Resources

- [Documentation](https://app.mytracelight.my.id/docs)
- [Issues](https://github.com/Endless-Creative-Corp/mytracelight-php/issues)

## License

Licensed under the MIT License. See LICENSE for copyright notices.
