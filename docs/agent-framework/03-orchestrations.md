# 03 — Orchestrations

## What it is

Orchestrations are pre-built multi-agent patterns from
`agent_framework.orchestrations`. Each is a builder that takes a list of
`participants` and produces a `Workflow` you run like an agent:

| Builder | Pattern | Fan | Use for |
|---------|---------|-----|---------|
| `SequentialBuilder` | pipeline | 1→1→1 | ordered stages, each building on the last |
| `ConcurrentBuilder` | fan-out / fan-in | 1→N→1 | independent analyses in parallel |
| `HandoffBuilder` | routing | triage→specialist | route a case to the right expert |
| `GroupChatBuilder` | moderated debate | N with a manager | multi-analyst deliberation |
| `MagenticBuilder` | planner-led | manager + workers | open-ended investigations |

## When to use which

- **Sequential** — "investigate and report": Triage → ThreatIntel → Quality,
  where each stage sees the prior conversation.
- **Concurrent** — "correlate all signals": run Triage, AIRuntime, Correlation,
  ThreatIntel at once, then merge.
- **Handoff** — a single alert that should go to exactly one specialist.
- **GroupChat** — severity disagreements needing back-and-forth.
- **Magentic** — a broad threat hunt with no fixed step list (manager plans).

## When not to

- Don't reach for GroupChat/Magentic when a Sequential or Concurrent pipeline is
  deterministic enough — they cost more tokens and are harder to reason about.
- Handoff requires `require_per_service_call_history_persistence=True` on **all**
  participants or `build()` raises `ValueError`.

## Advantages

- No hand-rolled `asyncio.gather` / message plumbing.
- Uniform `workflow.run(task, stream=...)` surface; `WorkflowRunResult.get_outputs()`.
- Each orchestration can be wrapped as an agent (`workflow.as_agent()`) and
  composed further.

## Disadvantages

- Output selection (`output_from` / `intermediate_output_from`) has rules worth
  learning before relying on which participant's text surfaces.
- Concurrent's default aggregator combines messages; labelling per-agent sections
  is on you (we do it in `_merge_outputs`).

## How the framework does it

```python
from agent_framework.orchestrations import ConcurrentBuilder, SequentialBuilder

# Fan-out / fan-in
workflow = ConcurrentBuilder(participants=[triage, ai_runtime, correlation, threat]).build()
result = await workflow.run("correlate all signals")
outputs = result.get_outputs()

# Ordered pipeline
pipeline = SequentialBuilder(participants=[triage, threat, quality]).build()
report = await pipeline.run("investigate and report")
```

## How our fleet uses it

Both live in [registry.py](../../backend/src/agents/registry.py) as orchestrator
tools:

- `run_parallel_investigation(task)` builds a `ConcurrentBuilder` over the four
  independent specialists and merges their briefs into one Markdown document via
  `_merge_outputs` (one `## Section` per agent). This **replaced** the previous
  hand-rolled `asyncio.gather` fan-out.
- `run_investigation_pipeline(task)` builds a `SequentialBuilder` over
  Triage → ThreatIntel → Quality and returns the final stage's output.

Routing to these tools is driven by
[orchestrator.md](../../backend/src/prompts/orchestrator.md):

- "correlate all signals" / "run all detections" → `run_parallel_investigation`
- "investigate and report" → `run_investigation_pipeline`
- "route this alert" / "who should own this alert" → `run_alert_handoff`
- "debate the severity" / "get a second opinion" → `run_severity_debate`
- "hunt for anything suspicious" / "proactive threat hunt" → `run_threat_hunt`

### Handoff — `run_alert_handoff`

`HandoffBuilder` with Triage as the start/router that hands a single alert to
exactly one of AIRuntime, Correlation, or ThreatIntel:

```python
workflow = (
    HandoffBuilder(participants=[triage, ai_runtime, correlation, threat_intel])
    .with_start_agent(triage)
    .add_handoff(triage, [ai_runtime, correlation, threat_intel])
    .build()
)
```

> Every specialist is built with `require_per_service_call_history_persistence=True`
> in [registry.py](../../backend/src/agents/registry.py) — Handoff's `build()`
> raises `ValueError` otherwise. The flag is harmless for the other run paths.

### GroupChat — `run_severity_debate`

`GroupChatBuilder` with a neutral `ManagerAgent` picking the next speaker across
Triage, Correlation, and Quality, capped at four rounds:

```python
workflow = (
    GroupChatBuilder(participants=[triage, correlation, quality], orchestrator_agent=manager)
    .with_max_rounds(4)
    .build()
)
```

### Magentic — `run_threat_hunt`

`MagenticBuilder` with a planning `ManagerAgent` that decomposes an open-ended
hunt and delegates across the four specialists until it concludes:

```python
workflow = MagenticBuilder(
    participants=[triage, ai_runtime, correlation, threat_intel],
    manager_agent=manager,
).build()
```

Magentic also supports `.with_plan_review()` (human approval of the plan before
execution) and `.with_checkpointing(...)` — wired in later HITL/checkpointing
phases.
