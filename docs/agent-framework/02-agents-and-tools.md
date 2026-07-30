# 02 — Agents & Tools

## What it is

An **agent** is an instruction-driven persona backed by a chat client and a set
of tools. A **tool** is a Python callable the model may invoke; the framework
generates the JSON schema from the function signature and docstring.

## When to use it

- **One agent** when a single persona + toolset can complete the task.
- **Tools** whenever the model needs to fetch data or take an action (here: KQL
  queries, Graph calls, Sentinel/Defender lookups, detection rules).
- Expose an **agent as a tool** (`agent.as_tool()`) so a higher-level agent can
  delegate to a specialist without you wiring message passing by hand.

## When not to

- Don't overload one agent with 20+ tools of unrelated concerns — split into
  specialists and delegate (our fleet uses 6 specialists + 1 orchestrator).
- Don't decorate a tool function with `@tool` if unit tests call it directly —
  `@tool` returns a `FunctionTool` that isn't a bare awaitable. Pass plain
  callables to `as_agent(tools=[...])`; they are auto-wrapped.

## Advantages

- Zero-boilerplate schema generation from type hints + docstrings.
- Auto tool-invocation loop (the framework calls the tool and feeds the result
  back to the model).
- `as_tool()` turns agents into composable units.

## Disadvantages

- Tool results re-enter the context window — large outputs cost tokens; return
  concise Markdown (our tools already do).
- Delegation via `as_tool()` runs the sub-agent to completion (no partial
  streaming of the sub-agent's tokens to the caller unless you add a callback).

## How the framework does it

```python
from agent_framework.foundry import FoundryChatClient
from azure.identity import DefaultAzureCredential

client = FoundryChatClient(project_endpoint=..., model="gpt-4o",
                           credential=DefaultAzureCredential())

async def query_security_alerts(where_clause: str = "", hours_back: int = 24) -> str:
    """Query SecurityAlert for recent alerts. Returns a Markdown table."""
    ...

triage = client.as_agent(
    name="TriageAgent",
    instructions="You triage Entra ID sign-in anomalies...",
    tools=[query_security_alerts],   # plain callable, auto-wrapped
)

# Expose a specialist as a delegation tool for the orchestrator:
delegate = triage.as_tool(name="call_triage_agent", arg_name="task",
                          description="Delegate sign-in triage to the TriageAgent.")
```

Run and stream:

```python
async for update in orchestrator.run("pull alerts for the last 24h", stream=True):
    for content in update.contents:
        if content.type == "text":
            print(content.text, end="")
```

## How our fleet uses it

- Six specialist agents are built in
  [registry.py](../../backend/src/agents/registry.py) with tools from
  [backend/src/tools/](../../backend/src/tools) — unchanged by the migration
  because `as_agent(tools=[...])` accepts the existing plain async functions.
- The orchestrator's toolset is the six specialists via `as_tool(name="call_*_agent")`
  plus two orchestration closures. Tool names containing `agent` are surfaced to
  the UI as `agent_transfer` events by
  [event_bridge.py](../../backend/src/streaming/event_bridge.py).
- Request-scoped data routing: tools resolve the active project's client bundle
  via `current_bundle()` ([context.py](../../backend/src/clients/context.py)), set
  once per SSE stream — so the shared fleet queries the right project's sources.

### `@tool` decorator (used later for approval)

The bare-callable path covers Phase 0. The `@tool` decorator — needed for
tool-approval gates and custom schemas — is documented in
[05-middleware-and-approval.md](05-middleware-and-approval.md):

```python
from agent_framework import tool

@tool(approval_mode="always_require")
async def isolate_device(device_id: str) -> str:
    """Isolate a device in Defender. Requires analyst approval."""
    ...
```
