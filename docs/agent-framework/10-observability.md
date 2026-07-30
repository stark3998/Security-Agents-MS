# 10 — Observability

## What it is

The Agent Framework is instrumented with OpenTelemetry: agent runs, tool calls,
and workflow supersteps emit GenAI-semantic spans and metrics.
`enable_instrumentation()` turns it on; `OTEL_EXPORTER_OTLP_*` env vars route the
telemetry to a collector or Azure Monitor / Application Insights.

## When to use it

- Always in staging/production — you want traces of multi-agent runs, tool
  latency, token usage, and failure points.
- When debugging why an orchestration took a path or an agent stalled.

## When not to

- Don't enable `enable_sensitive_data=True` in production unless you've cleared
  logging prompt/response bodies with your compliance owner (PII/secrets risk).

## Advantages

- Standard OTel → works with any OTLP backend and App Insights.
- Per-executor spans make workflow bottlenecks visible.
- Ties into the existing [app_insights_client.py](../../backend/src/clients/app_insights_client.py).

## Disadvantages

- Exporter/collector setup and cost.
- Span cardinality can grow with large fan-outs — sample where needed.

## Config

| Var | Purpose |
|-----|---------|
| `ENABLE_INSTRUMENTATION` | master toggle |
| `ENABLE_SENSITIVE_DATA` | include prompt/response bodies (default off) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP collector / App Insights endpoint |
| `OTEL_SERVICE_NAME` | service name in traces |

## How our fleet uses it

[observability.py](../../backend/src/agents/observability.py) exposes
`configure_observability(enable_sensitive=False)`, a safe wrapper over
`enable_instrumentation(...)` — call it once at startup. Exporters are env-driven,
so pointing `OTEL_EXPORTER_OTLP_ENDPOINT` at the App Insights OTLP endpoint ships
fleet traces alongside the app's existing telemetry.
Coverage: [test_observability_eval.py](../../backend/tests/test_observability_eval.py).
