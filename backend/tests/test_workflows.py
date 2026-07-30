"""Tests for the explicit WorkflowBuilder graph workflows (Phase 3)."""

from __future__ import annotations

import pytest

from src.workflows.investigation_graph import (
    _severity,
    run_investigation_graph,
    run_parallel_scan,
)


def test_severity_classification():
    assert _severity("Critical privilege escalation") == "high"
    assert _severity("MFA fatigue and brute force") == "medium"
    assert _severity("routine sign-in review") == "low"


@pytest.mark.asyncio
async def test_high_severity_routes_to_deep_correlation():
    out = await run_investigation_graph("Critical exfil with impossible travel")
    assert "Severity:** high" in out
    assert "deep_correlation" in out


@pytest.mark.asyncio
async def test_low_severity_routes_to_quick_summary():
    out = await run_investigation_graph("routine access review")
    assert "Severity:** low" in out
    assert "quick_summary" in out


@pytest.mark.asyncio
async def test_medium_severity_uses_quick_path():
    out = await run_investigation_graph("prompt injection attempt observed")
    assert "Severity:** medium" in out
    assert "quick_summary" in out


@pytest.mark.asyncio
async def test_parallel_scan_aggregates_all_detectors():
    out = await run_parallel_scan("suspicious IP 1.2.3.4")
    assert "Parallel Scan" in out
    assert "identity:" in out
    assert "ai_runtime:" in out
    assert "threat_intel:" in out
