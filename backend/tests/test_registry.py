"""Tests for the AgentRegistry with the two new specialist agents."""

from __future__ import annotations

import pytest

from src.agents.registry import AgentRegistry, load_prompt
from src.clients.foundry_client import FoundryClient
from src.config import Settings


def _registry() -> AgentRegistry:
    settings = Settings(LOCAL_MODE=True)
    return AgentRegistry(FoundryClient(settings), settings)


def test_agent_names_include_new_specialists():
    assert "correlation" in AgentRegistry._AGENT_NAMES
    assert "ai_runtime" in AgentRegistry._AGENT_NAMES


@pytest.mark.asyncio
async def test_local_mode_assigns_mock_ids_for_new_agents():
    reg = _registry()
    await reg.initialize()
    assert reg.get_id("correlation") == "mock-correlation-id"
    assert reg.get_id("ai_runtime") == "mock-ai_runtime-id"
    assert reg.get_id("orchestrator") == "mock-orchestrator-id"


def test_build_routing_tools_includes_new_closures():
    reg = _registry()
    tools = reg._build_routing_tools("t", "ti", "corr", "air", "rem", "qual")
    names = {fn.__name__ for fn in tools}
    assert "call_correlation_agent" in names
    assert "call_ai_runtime_agent" in names


def test_new_prompt_files_load():
    assert load_prompt("correlation").strip()
    assert load_prompt("ai_runtime").strip()
