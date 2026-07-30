# src/workflows/hitl_checkpoint.py
"""Human-in-the-loop and durable checkpointing showcases.

Checkpointing uses the real ``InMemoryCheckpointStorage`` (swap for
``CosmosCheckpointStorage`` in production) to persist a workflow's state at every
superstep, so a long investigation can pause and resume without losing progress.

HITL is shown here as an approval gate around a remediation action. The
workflow-native equivalent is ``ctx.request_info(request, ResponseType)``, which
pauses the run and is resumed with ``workflow.run(responses={request_id: answer})``;
that pattern is documented in the HITL spoke.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from agent_framework import InMemoryCheckpointStorage

from .investigation_graph import build_investigation_graph


# --------------------------------------------------------------------------- checkpointing


async def run_with_checkpoints(
    alert_text: str,
    storage: InMemoryCheckpointStorage | None = None,
) -> tuple[str, InMemoryCheckpointStorage, list[Any]]:
    """Run the investigation graph, checkpointing every superstep.

    Returns the report text, the storage, and the list of saved checkpoints.
    """
    storage = storage or InMemoryCheckpointStorage()
    workflow = build_investigation_graph()
    result = await workflow.run(alert_text, checkpoint_storage=storage)
    checkpoints = await storage.list_checkpoints(workflow_name=workflow.name)
    outputs = result.get_outputs()
    return (str(outputs[0]) if outputs else ""), storage, list(checkpoints)


async def resume_from_earliest(storage: InMemoryCheckpointStorage) -> str:
    """Rebuild the workflow and resume it from the earliest saved checkpoint.

    Resuming from a mid-run checkpoint replays the remaining supersteps to
    completion; resuming from the terminal checkpoint yields nothing (the run
    already finished).
    """
    workflow = build_investigation_graph()
    checkpoints = await storage.list_checkpoints(workflow_name=workflow.name)
    if not checkpoints:
        return ""
    earliest = sorted(checkpoints, key=lambda c: c.iteration_count)[0]
    result = await workflow.run(
        checkpoint_id=earliest.checkpoint_id,
        checkpoint_storage=storage,
    )
    outputs = result.get_outputs()
    return str(outputs[0]) if outputs else ""


# --------------------------------------------------------------------------- human-in-the-loop


async def remediate_with_approval(
    action: str,
    approver: Callable[[str], Awaitable[bool]],
) -> str:
    """Gate a remediation *action* behind a human *approver* decision.

    approver: an async callback that returns True to approve, False to deny —
    in production this is the analyst responding to a paused run.
    """
    approved = await approver(action)
    if not approved:
        return f"DENIED: '{action}' was not approved by an analyst."
    return f"APPROVED: '{action}' cleared for execution (advisory — fleet is read-only)."
