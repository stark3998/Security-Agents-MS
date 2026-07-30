# 09 — Human-in-the-Loop & Checkpointing

## What it is

- **HITL** pauses a run to get a human decision. Two mechanisms: per-tool
  approval (`@tool(approval_mode="always_require")`, see spoke 05) and
  workflow-level `ctx.request_info(request, ResponseType)`, which suspends the
  workflow until the caller resumes with `workflow.run(responses={...})`.
- **Checkpointing** persists a workflow's state at every superstep so a long run
  can pause and resume — across process restarts when backed by durable storage
  (`InMemoryCheckpointStorage` for dev, `CosmosCheckpointStorage` for prod).

## When to use it

- **HITL** — before any state-changing remediation (approve isolate/disable), or
  to let an analyst steer a Magentic plan (`MagenticBuilder.with_plan_review()`).
- **Checkpointing** — long investigations, scheduled hunts that may be evicted,
  or any run you want to resume after an approval that arrives minutes later.

## When not to

- Don't checkpoint trivial, fast runs — it's overhead with no payoff.
- Don't block on `request_info` without a durable checkpoint if the human may
  take a long time; pair HITL with checkpointing for resilience.

## Advantages

- Hard safety gate for dangerous actions; auditable approve/deny.
- Resume-from-checkpoint means no lost progress on long or interrupted runs.
- Resuming from a mid-run checkpoint replays only the remaining supersteps.

## Disadvantages

- Correlating `request_info` responses and resuming needs care (stable participant
  names for Magentic; matching `request_id`).
- Durable checkpoints add storage writes per superstep.

## How our fleet uses it

[hitl_checkpoint.py](../../backend/src/workflows/hitl_checkpoint.py):

- `run_with_checkpoints(alert)` runs the investigation graph with
  `InMemoryCheckpointStorage`, saving a checkpoint per superstep.
- `resume_from_earliest(storage)` rebuilds the workflow and resumes from the
  earliest checkpoint, replaying the remaining supersteps to completion.
- `remediate_with_approval(action, approver)` gates a remediation behind an async
  human decision (the analyst response).

```python
report, storage, checkpoints = await run_with_checkpoints("Critical exfil detected")
resumed = await resume_from_earliest(storage)   # replays remaining steps
```

Workflow-native HITL (`ctx.request_info`) pattern:

```python
@executor(id="propose")
async def propose(finding: dict, ctx: WorkflowContext) -> None:
    await ctx.request_info({"action": "disable_account"}, ApprovalDecision)
# resume: await workflow.run(responses={request_id: ApprovalDecision(approved=True)})
```

Coverage: [test_hitl_checkpoint.py](../../backend/tests/test_hitl_checkpoint.py).
