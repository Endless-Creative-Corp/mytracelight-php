# Changelog

## 1.1.0

- Runtime protection (`MyTraceLight\Rasp\Rasp`): detects attacks in requests, and checks for SQL, shell, file and URL sinks. It reports by default (`monitor`) and rejects attacks in `block` mode. Nothing is active until you call `Rasp::protect()` or add the PSR-15 middleware.
- Decoys: paths and API keys no legitimate client uses, from your MyTraceLight settings. Using one is reported as a critical detection.

## 1.0.0

First MyTraceLight release.

- Traces travel in the `mytracelight-trace` header and in `mytracelight-*` baggage members.
- Requests authenticate with `X-MyTraceLight-Auth`; `X-MyTraceLight-Rate-Limits` tells the SDK when to slow down.
- Attributes set by the SDK start with `mytracelight.`, for example `mytracelight.op` and `mytracelight.release`.
- To continue a trace, both services need a MyTraceLight SDK, or OpenTelemetry instrumentation that propagates
  W3C `traceparent`.
