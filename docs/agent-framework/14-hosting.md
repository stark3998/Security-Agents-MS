# 14 — Hosting (Azure Functions, Durable Task, A2A)

## What it is

Ways to host Agent Framework agents beyond the interactive FastAPI chat:

| Option | Use for | Package |
|--------|---------|---------|
| Azure Functions | HTTP or timer-triggered serverless entrypoints | `agent-framework-azurefunctions` (`--pre`) |
| Durable Task | long-running, stateful, resumable orchestrations | Durable Functions |
| A2A server | expose an agent over the A2A protocol | `A2AExecutor` |
| Foundry Hosted Agents | package/deploy as a managed Foundry agent | Foundry |

## When to use which

- **Azure Functions (timer)** — scheduled, unattended threat hunts (e.g. hourly).
- **Azure Functions (HTTP)** — a serverless invocation endpoint separate from the
  chat app.
- **Durable Task** — multi-step hunts that must survive restarts and resume from
  checkpoints (pairs with the Checkpointing spoke).
- **A2A server** — let other teams' agents call the fleet.
- **Foundry Hosted Agents** — hand agent lifecycle/scaling to Foundry (the legacy
  server-managed style, kept as a showcase).

## When not to

- Don't move the interactive SSE chat to Functions — long-lived streaming fits the
  Container App better. Use Functions for unattended/triggered work.

## Advantages / disadvantages

- **+** Serverless scale-to-zero for periodic hunts; Durable gives durable state.
- **−** Cold starts; execution-time limits (favor Durable for long runs).

## How our fleet uses it

[scheduled_hunt.py](../../backend/src/hosting/scheduled_hunt.py) is the
framework-agnostic core for unattended hunts:

- `build_scheduled_hunt_request(now)` — the hunt prompt for a given time.
- `run_scheduled_hunt(runner, now)` — drive a hunt via an orchestrator `runner`.

An Azure Functions timer trigger wires it up (deployment layer):

```python
# function_app.py
import azure.functions as func
from src.hosting.scheduled_hunt import run_scheduled_hunt

app = func.FunctionApp()

@app.timer_trigger(schedule="0 0 * * * *", arg_name="timer")  # hourly
async def scheduled_hunt(timer: func.TimerRequest) -> None:
    async def runner(request: str) -> str:
        agent = build_orchestrator()          # live FoundryChatClient
        return (await agent.run(request)).text
    await run_scheduled_hunt(runner)
```

Coverage (core helpers): [test_hosting.py](../../backend/tests/test_hosting.py).
