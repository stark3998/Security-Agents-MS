"""Tests for Phase 7: HITL approval gate and workflow checkpointing."""

from __future__ import annotations

import pytest

from src.workflows.hitl_checkpoint import (
    remediate_with_approval,
    resume_from_earliest,
    run_with_checkpoints,
)


@pytest.mark.asyncio
async def test_checkpoints_are_saved_per_superstep():
    report, storage, checkpoints = await run_with_checkpoints("Critical privilege escalation")
    assert "Structured Investigation" in report
    assert len(checkpoints) >= 1


@pytest.mark.asyncio
async def test_resume_from_earliest_checkpoint():
    _, storage, _ = await run_with_checkpoints("Critical exfil detected")
    resumed = await resume_from_earliest(storage)
    assert "Structured Investigation" in resumed


@pytest.mark.asyncio
async def test_approval_gate_approves():
    async def approver(_action: str) -> bool:
        return True

    out = await remediate_with_approval("disable account alice@contoso.com", approver)
    assert out.startswith("APPROVED")


@pytest.mark.asyncio
async def test_approval_gate_denies():
    async def approver(_action: str) -> bool:
        return False

    out = await remediate_with_approval("isolate device abc123", approver)
    assert out.startswith("DENIED")
