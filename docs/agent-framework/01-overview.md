# 01 — Overview & Mental Model

## What it is

The Microsoft Agent Framework is a Python toolkit for building LLM agents and
multi-agent systems on top of a chat client. The core objects are:

- **Chat client** — a provider binding (here `FoundryChatClient`) that knows how
  to talk to a model and invoke tools.
- **Agent** — an instruction-driven persona with a toolset, created from a chat
  client via `client.as_agent(...)`. Runs via `agent.run(msg, stream=...)`.
- **Tool** — a Python callable the model can invoke. Plain functions are
  auto-wrapped; the `@tool` decorator adds options (approval, schema, limits).
- **Orchestration / Workflow** — ways to compose multiple agents (sequential,
  concurrent, handoff, group chat, magentic, or an explicit graph).

## Mental model for our fleet

```mermaid
flowchart TD
    U[Analyst message] --> O[OrchestratorAgent]
    O -->|as_tool| T[TriageAgent]
    O -->|as_tool| TI[ThreatIntelAgent]
    O -->|as_tool| C[CorrelationAgent]
    O -->|as_tool| AIR[AIRuntimeAgent]
    O -->|as_tool| R[RemediationAgent]
    O -->|as_tool| Q[QualityAgent]
    O -->|ConcurrentBuilder| PW[run_parallel_investigation]
    O -->|SequentialBuilder| SW[run_investigation_pipeline]
```

The orchestrator is a single agent whose tools are (a) the six specialists
exposed via `as_tool()` and (b) two orchestration closures that fan work out via
the Concurrent and Sequential builders.

## When to use the framework vs. the raw SDK

| Use the framework when… | Use a raw provider SDK when… |
|---|---|
| You want multi-agent composition, tools, streaming, middleware | You need a single one-shot completion with no tooling |
| You want portability across providers (Foundry, OpenAI, Azure OpenAI) | You are pinned to one provider's preview feature not yet surfaced |
| You want built-in orchestrations, checkpointing, observability | You already have a bespoke orchestration you must keep |

## Advantages

- One programming model across providers and orchestration styles.
- Async-native streaming (`async for update in agent.run(..., stream=True)`).
- Rich composition primitives without hand-rolled fan-out/fan-in.

## Disadvantages

- Another dependency surface and version to track (currently `1.12.x`).
- Client-side agents mean history/session management is your responsibility
  (see the Memory spoke).

## How our fleet uses it

- Client: [foundry_client.py](../../backend/src/clients/foundry_client.py) wraps
  `FoundryChatClient` and exposes `.chat_client` / `.model`.
- Fleet assembly: [registry.py](../../backend/src/agents/registry.py) builds the
  seven agents and the orchestrator's toolset.
- Streaming: [sse_router.py](../../backend/src/streaming/sse_router.py) +
  [event_bridge.py](../../backend/src/streaming/event_bridge.py) translate
  `AgentResponseUpdate` content into the SSE contract the frontend consumes.
