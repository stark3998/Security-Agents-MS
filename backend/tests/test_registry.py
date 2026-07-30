"""Tests for the AgentRegistry after the Agent Framework migration."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.agents.registry import AgentRegistry, _merge_outputs, load_prompt
from src.clients.foundry_client import FoundryClient
from src.config import Settings


def _registry() -> AgentRegistry:
    settings = Settings(LOCAL_MODE=True)
    return AgentRegistry(FoundryClient(settings), settings)


def _fake_agent(name: str) -> MagicMock:
    agent = MagicMock()
    agent.name = name
    # as_tool returns a marker carrying the requested tool name so tests can assert.
    agent.as_tool.side_effect = lambda *, name, **kw: SimpleNamespace(tool_name=name)
    return agent


def test_agent_names_include_new_specialists():
    assert "correlation" in AgentRegistry._AGENT_NAMES
    assert "ai_runtime" in AgentRegistry._AGENT_NAMES


@pytest.mark.asyncio
async def test_local_mode_builds_no_agents():
    reg = _registry()
    await reg.initialize()
    with pytest.raises(KeyError):
        reg.get_agent("orchestrator")


def test_build_orchestrator_tools_includes_orchestrations():
    reg = _registry()
    agents = [_fake_agent(n) for n in ("t", "ti", "corr", "air", "rem", "qual", "mgr")]
    tools = reg._build_orchestrator_tools(*agents)

    delegation_names = {getattr(t, "tool_name", None) for t in tools if hasattr(t, "tool_name")}
    assert "call_triage_agent" in delegation_names
    assert "call_correlation_agent" in delegation_names
    assert "call_ai_runtime_agent" in delegation_names

    closure_names = {getattr(t, "__name__", None) for t in tools if callable(t)}
    assert "run_parallel_investigation" in closure_names
    assert "run_investigation_pipeline" in closure_names
    assert "run_alert_handoff" in closure_names
    assert "run_severity_debate" in closure_names
    assert "run_threat_hunt" in closure_names


def test_merge_outputs_labels_each_section():
    outputs = [SimpleNamespace(text="alpha"), SimpleNamespace(text="beta")]
    merged = _merge_outputs(["TriageAgent", "AIRuntimeAgent"], outputs)
    assert "## TriageAgent" in merged
    assert "## AIRuntimeAgent" in merged
    assert "alpha" in merged and "beta" in merged


def test_new_prompt_files_load():
    assert load_prompt("correlation").strip()
    assert load_prompt("ai_runtime").strip()
