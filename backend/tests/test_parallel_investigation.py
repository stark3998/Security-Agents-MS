"""Tests for the orchestrator's fan-out and pipeline orchestration tools.

``run_parallel_investigation`` fans the four independent specialists out via an
Agent Framework Concurrent orchestration; ``run_investigation_pipeline`` chains
Triage → ThreatIntel → Quality via a Sequential orchestration. Both builders are
faked so the tests run without Azure.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.agents.registry import AgentRegistry
from src.clients.foundry_client import FoundryClient
from src.config import Settings


def _registry() -> AgentRegistry:
    settings = Settings(LOCAL_MODE=True)
    return AgentRegistry(FoundryClient(settings), settings)


def _fake_agent(name: str) -> MagicMock:
    agent = MagicMock()
    agent.name = name
    agent.as_tool.side_effect = lambda *, name, **kw: SimpleNamespace(tool_name=name)
    return agent


class _FakeResult:
    def __init__(self, outputs):
        self._outputs = outputs

    def get_outputs(self):
        return self._outputs


class _FakeWorkflow:
    def __init__(self, participants):
        self._participants = participants

    async def run(self, task):
        return _FakeResult(
            [SimpleNamespace(text=f"brief from {p.name}") for p in self._participants]
        )


class _FakeBuilder:
    def __init__(self, *, participants, **kwargs):
        self._participants = participants

    # Fluent no-ops so Handoff/GroupChat chains build cleanly.
    def with_start_agent(self, *_a, **_k):
        return self

    def add_handoff(self, *_a, **_k):
        return self

    def with_max_rounds(self, *_a, **_k):
        return self

    def with_autonomous_mode(self, *_a, **_k):
        return self

    def build(self):
        return _FakeWorkflow(self._participants)


def _tools(reg: AgentRegistry, monkeypatch):
    for builder in ("Concurrent", "Sequential", "Handoff", "GroupChat", "Magentic"):
        monkeypatch.setattr(f"agent_framework.orchestrations.{builder}Builder", _FakeBuilder)
    agents = {
        "triage": _fake_agent("TriageAgent"),
        "threat_intel": _fake_agent("ThreatIntelAgent"),
        "correlation": _fake_agent("CorrelationAgent"),
        "ai_runtime": _fake_agent("AIRuntimeAgent"),
        "remediation": _fake_agent("RemediationAgent"),
        "quality": _fake_agent("QualityAgent"),
        "manager": _fake_agent("ManagerAgent"),
    }
    tools = reg._build_orchestrator_tools(
        agents["triage"],
        agents["threat_intel"],
        agents["correlation"],
        agents["ai_runtime"],
        agents["remediation"],
        agents["quality"],
        agents["manager"],
    )
    return {getattr(t, "__name__", getattr(t, "tool_name", None)): t for t in tools}


def test_orchestration_tools_registered(monkeypatch):
    reg = _registry()
    by_name = _tools(reg, monkeypatch)
    assert "run_parallel_investigation" in by_name
    assert "run_investigation_pipeline" in by_name
    assert "run_alert_handoff" in by_name
    assert "run_severity_debate" in by_name
    assert "run_threat_hunt" in by_name
    assert "call_triage_agent" in by_name
    assert "call_correlation_agent" in by_name


@pytest.mark.asyncio
async def test_parallel_investigation_merges_four_labelled_sections(monkeypatch):
    reg = _registry()
    tool = _tools(reg, monkeypatch)["run_parallel_investigation"]

    result = await tool("correlate all signals")

    for label in ("TriageAgent", "AIRuntimeAgent", "CorrelationAgent", "ThreatIntelAgent"):
        assert f"## {label}" in result
    assert "brief from TriageAgent" in result


@pytest.mark.asyncio
async def test_investigation_pipeline_returns_final_stage(monkeypatch):
    reg = _registry()
    tool = _tools(reg, monkeypatch)["run_investigation_pipeline"]

    result = await tool("investigate and report")

    # Sequential pipeline returns only the final (Quality) stage output.
    assert "brief from QualityAgent" in result
    assert "brief from TriageAgent" not in result


@pytest.mark.asyncio
async def test_alert_handoff_returns_specialist_result(monkeypatch):
    reg = _registry()
    tool = _tools(reg, monkeypatch)["run_alert_handoff"]

    result = await tool("route this alert")

    assert "## Handoff Result" in result


@pytest.mark.asyncio
async def test_severity_debate_returns_outcome(monkeypatch):
    reg = _registry()
    tool = _tools(reg, monkeypatch)["run_severity_debate"]

    result = await tool("debate the severity")

    assert "## Debate Outcome" in result
    assert "brief from QualityAgent" in result


@pytest.mark.asyncio
async def test_threat_hunt_returns_report(monkeypatch):
    reg = _registry()
    tool = _tools(reg, monkeypatch)["run_threat_hunt"]

    result = await tool("hunt for anything suspicious")

    assert "## Hunt Report" in result
