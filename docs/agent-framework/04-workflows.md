# 04 — Workflows (graph, functional, control-flow, parallelism)

## What it is

Below the pre-built orchestrations sits the raw workflow engine:
`WorkflowBuilder` composes **executors** (nodes) connected by **edges**. An
executor is any typed unit of work — a function (`@executor`), a class, or an
agent. Messages flow along edges; a node calls `ctx.send_message(...)` to pass
data downstream and `ctx.yield_output(...)` to emit a workflow result.

Two authoring styles:

- **Graph** — declare executors and edges explicitly (`add_edge`,
  `add_fan_out_edges`, `add_fan_in_edges`, `add_switch_case_edge_group`).
- **Functional** — write the flow as a plain async function using native
  control flow (`if`/`else`, loops, `asyncio.gather`); mark steps with `@step`.

## When to use it

- Use a **graph** when the topology is fixed and you want explicit routing,
  conditional branches, or fan-out/fan-in with typed edges.
- Use **functional** when the flow is naturally expressed as Python control flow
  and you don't need a visual graph or per-node checkpointing.
- Use **orchestrations** (previous spoke) when a named multi-agent pattern
  already fits — don't hand-build what `SequentialBuilder`/`ConcurrentBuilder`
  give you.

## When not to

- Don't build a graph for a straight line of steps — that's an orchestration or
  a functional pipeline.
- Don't fan-in from conditional branches where only one fires (the fan-in waits
  for all sources). Route both branches to a plain node instead (what our
  conditional graph does).

## Advantages

- Deterministic, typed, and unit-testable **without a model** when executors are
  pure functions.
- Conditional edges and switch-case groups give precise control over routing.
- Fan-out/fan-in is first-class (`add_fan_out_edges` / `add_fan_in_edges`).
- Graphs export to diagrams (`WorkflowViz`) and support checkpointing.

## Disadvantages

- More ceremony than a functional pipeline for simple flows.
- Output selection (`output_from`) rules apply once multiple nodes yield.

## How the framework does it

```python
from agent_framework import WorkflowBuilder, WorkflowContext, executor

@executor(id="classify")
async def classify(alert: str, ctx: WorkflowContext[dict]) -> None:
    await ctx.send_message({"alert": alert, "severity": severity_of(alert)})

@executor(id="report")
async def report(payload: dict, ctx: WorkflowContext[object, str]) -> None:
    await ctx.yield_output(render(payload))

workflow = (
    WorkflowBuilder(start_executor=classify)
    .add_edge(classify, deep_correlation, condition=lambda m: m["severity"] == "high")
    .add_edge(classify, quick_summary, condition=lambda m: m["severity"] != "high")
    .add_edge(deep_correlation, report)
    .add_edge(quick_summary, report)
    .build()
)
result = await workflow.run("Critical privilege escalation")
print(result.get_outputs()[0])
```

## How our fleet uses it

[investigation_graph.py](../../backend/src/workflows/investigation_graph.py)
ships two runnable, model-free graphs used as WorkflowBuilder showcases:

- **Conditional routing** — `build_investigation_graph()` /
  `run_investigation_graph(text)`: `classify → (deep_correlation | quick_summary)
  → report`, branching on a severity heuristic. Demonstrates typed function
  executors and conditional edges.
- **Fan-out / fan-in** — `build_parallel_scan_graph()` /
  `run_parallel_scan(text)`: `dispatch → [identity, ai_runtime, threat_intel] →
  aggregate`. Demonstrates `add_fan_out_edges` + `add_fan_in_edges`.

Because the executors are pure functions, both graphs run in-process and are
covered by [test_workflows.py](../../backend/tests/test_workflows.py) with no
Azure dependency.

### Agent nodes (graph + agents)

Executors can also be agents. The same builder wires the specialist agents into
a graph with a conditional edge on the classifier's output — this needs a live
`FoundryChatClient`, so it's shown here as a pattern rather than wired into the
default chat path:

```python
WorkflowBuilder(start_executor=triage) \
    .add_edge(triage, correlation, condition=is_high_severity) \
    .add_edge(triage, quality, condition=is_low_severity) \
    .build()
```
