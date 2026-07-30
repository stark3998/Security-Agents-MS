# 05 — Tool Approval & Middleware

## What it is

**Middleware** wraps a run and can observe, mutate, short-circuit, or retry it:

- `AgentMiddleware` wraps a whole agent run (`process(context, call_next)` where
  `context` exposes `agent`, `messages`, `result`, `metadata`).
- `FunctionMiddleware` wraps a single tool call (`context` exposes `function`,
  `arguments`, `result`).

**Tool approval** is a per-tool gate: `@tool(approval_mode="always_require")`
makes the framework pause the run and emit an approval request that a human must
accept before the tool executes.

## When to use it

- **Audit logging** — a compliance trail of every agent run (who/what/when).
- **Security guard** — reject prompt-injection attempts before they reach the model.
- **Retry** — smooth over transient data-source failures on tool calls.
- **Tool approval** — any state-changing action (disable account, isolate device).

## When not to

- Don't put business logic in middleware that belongs in a tool or the agent.
- Don't gate read-only tools with approval — it just adds friction. Our data
  query tools are ungated; only remediation writes are gated.

## Advantages

- Cross-cutting concerns live in one place, composed per agent via `middleware=[...]`.
- Approval gates give a hard human-in-the-loop checkpoint for dangerous actions.

## Disadvantages

- Short-circuiting middleware must set a valid result or the run ends abruptly.
- Ordering matters — middleware runs in the order supplied.

## How the framework does it

```python
from agent_framework import AgentMiddleware, tool

class AuditLoggingMiddleware(AgentMiddleware):
    async def process(self, context, call_next):
        log_start(context.agent.name)
        await call_next()
        log_end(context.agent.name)

agent = client.as_agent(name="OrchestratorAgent", instructions=..., tools=...,
                        middleware=[AuditLoggingMiddleware(), SecurityGuardMiddleware()])

@tool(approval_mode="always_require")
async def isolate_device(device_id: str) -> str:
    """Isolate a device. Requires analyst approval."""
    ...
```

## How our fleet uses it

- [middleware.py](../../backend/src/agents/middleware.py):
  - `AuditLoggingMiddleware` and `SecurityGuardMiddleware` are attached to the
    **OrchestratorAgent** in [registry.py](../../backend/src/agents/registry.py).
    The guard short-circuits runs whose messages match prompt-injection patterns.
  - `RetryMiddleware` (a `FunctionMiddleware`) retries flaky tool calls with backoff.
- [remediation_tools.py](../../backend/src/tools/remediation_tools.py): three
  approval-gated write tools (`disable_user_account`, `isolate_device`,
  `revoke_sessions`), each `approval_mode="always_require"`. The fleet is
  read-only by policy, so their bodies are inert — they exist to demonstrate the
  gate. See [test_middleware_memory.py](../../backend/tests/test_middleware_memory.py).
