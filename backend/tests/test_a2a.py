"""Tests for Phase 6: A2A remote agent consumption."""

from __future__ import annotations

from agent_framework.a2a import A2AAgent

from src.agents.a2a import build_remote_soc_agent, remote_soc_as_tool


def test_build_remote_soc_agent():
    agent = build_remote_soc_agent("http://partner-soc:5001/", name="partner")
    assert isinstance(agent, A2AAgent)
    assert agent.name == "partner"


def test_remote_soc_as_tool():
    tool = remote_soc_as_tool("http://partner-soc:5001/")
    assert tool.name == "call_remote_soc"
