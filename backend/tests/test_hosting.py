"""Tests for Phase 9: scheduled-hunt hosting entrypoint."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.hosting.scheduled_hunt import build_scheduled_hunt_request, run_scheduled_hunt


def test_build_scheduled_hunt_request_includes_timestamp():
    now = datetime(2026, 7, 30, 9, 0, 0, tzinfo=timezone.utc)
    req = build_scheduled_hunt_request(now)
    assert "2026-07-30T09:00:00Z" in req
    assert "threat hunt" in req.lower()


@pytest.mark.asyncio
async def test_run_scheduled_hunt_invokes_runner():
    captured = {}

    async def runner(request: str) -> str:
        captured["request"] = request
        return "## Findings\n\nnothing critical"

    now = datetime(2026, 7, 30, 9, 0, 0, tzinfo=timezone.utc)
    report = await run_scheduled_hunt(runner, now)
    assert "Findings" in report
    assert "2026-07-30T09:00:00Z" in captured["request"]
