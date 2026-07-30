# 13 — DevUI

## What it is

DevUI (`agent-framework-devui`) is a local developer web app that discovers your
agents and workflows and lets you chat with them, inspect tool calls, and view
traces — plus an OpenAI-compatible endpoint for scripted local testing. It is a
dev tool, run from a script, not embedded in the production FastAPI app.

## When to use it

- Iterating on an agent's instructions or toolset without wiring up the frontend.
- Eyeballing tool calls, orchestration transfers, and streamed output.
- Quick manual QA of a workflow before writing automated tests.

## When not to

- Not for production hosting — it has no auth by default and targets developer
  workflows (`mode="developer"`).

## Advantages

- Zero-frontend way to exercise agents and workflows.
- Built-in trace/tool-call inspection speeds debugging.

## Disadvantages

- Separate process/port; not part of the app's auth or routing.

## How our fleet uses it

[devui.py](../../backend/src/agents/devui.py):

- `fleet_entities(registry)` collects the built agents (orchestrator + specialists)
  for discovery.
- `launch_devui(entities, port=8080)` serves them via `agent_framework.devui.serve`.

```python
from src.agents.devui import fleet_entities, launch_devui
launch_devui(fleet_entities(agent_registry))   # opens http://127.0.0.1:8080
```

Requires a live `FoundryChatClient` (non-`LOCAL_MODE`) so the agents exist.
Coverage (discovery helper): [test_observability_eval.py](../../backend/tests/test_observability_eval.py).
