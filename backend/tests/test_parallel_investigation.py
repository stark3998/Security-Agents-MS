"""Tests for the orchestrator's ``run_parallel_investigation`` fan-out tool.

Proves the four independent specialists (Triage, AIRuntime, Correlation,
ThreatIntel) run concurrently via ``asyncio.gather`` rather than sequentially.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from src.agents import registry as registry_module
from src.agents.registry import AgentRegistry
from src.clients.foundry_client import FoundryClient
from src.config import Settings

_SLEEP = 0.1


def _registry() -> AgentRegistry:
    settings = Settings(LOCAL_MODE=True)
    return AgentRegistry(FoundryClient(settings), settings)


def _get_parallel_tool(reg: AgentRegistry):
    tools = reg._build_routing_tools(
        "triage-id",
        "threat-id",
        "correlation-id",
        "ai-runtime-id",
        "remediation-id",
        "quality-id",
    )
    by_name = {fn.__name__: fn for fn in tools}
    return by_name["run_parallel_investigation"]


def test_parallel_tool_registered_alongside_sequential_closures():
    reg = _registry()
    tools = reg._build_routing_tools("t", "ti", "corr", "air", "rem", "qual")
    names = {fn.__name__ for fn in tools}
    # New fan-out tool present, existing sequential closures intact
    assert "run_parallel_investigation" in names
    assert "call_triage_agent" in names
    assert "call_correlation_agent" in names
    assert "call_ai_runtime_agent" in names


@pytest.mark.asyncio
async def test_fan_out_runs_agents_concurrently(monkeypatch):
    invoked: list[str] = []
    spans: list[tuple[float, float]] = []

    async def _fake_run_sub_agent(foundry, agent_id, task):
        start = time.perf_counter()
        invoked.append(agent_id)
        await asyncio.sleep(_SLEEP)
        end = time.perf_counter()
        spans.append((start, end))
        return f"brief from {agent_id}"

    monkeypatch.setattr(registry_module, "_run_sub_agent", _fake_run_sub_agent)

    reg = _registry()
    tool = _get_parallel_tool(reg)

    start = time.perf_counter()
    await tool("correlate all signals")
    elapsed = time.perf_counter() - start

    # All four independent specialists were invoked exactly once
    assert set(invoked) == {"triage-id", "ai-runtime-id", "correlation-id", "threat-id"}
    assert len(invoked) == 4

    # Overlap proves concurrency: wall-time far below 4x a single sleep
    assert elapsed < 2 * _SLEEP

    # Their execution windows actually overlapped (not run back-to-back)
    latest_start = max(s for s, _ in spans)
    earliest_end = min(e for _, e in spans)
    assert latest_start < earliest_end


@pytest.mark.asyncio
async def test_merged_output_labels_each_agent(monkeypatch):
    async def _fake_run_sub_agent(foundry, agent_id, task):
        return f"brief from {agent_id}"

    monkeypatch.setattr(registry_module, "_run_sub_agent", _fake_run_sub_agent)

    reg = _registry()
    tool = _get_parallel_tool(reg)
    result = await tool("correlate all signals")

    # One labelled markdown section per fanned-out agent
    for label in ("TriageAgent", "AIRuntimeAgent", "CorrelationAgent", "ThreatIntelAgent"):
        assert f"## {label}" in result
    # Each specialist's brief is included
    for agent_id in ("triage-id", "ai-runtime-id", "correlation-id", "threat-id"):
        assert f"brief from {agent_id}" in result
