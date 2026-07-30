"""Tests for Phase 5: MCP client tools and server exposure."""

from __future__ import annotations

from unittest.mock import MagicMock

from agent_framework import MCPStdioTool, MCPStreamableHTTPTool

from src.agents.mcp import (
    build_attack_kb_mcp_tool,
    build_threat_intel_mcp_tool,
    expose_agent_as_mcp,
)


def test_threat_intel_tool_is_http_mcp():
    tool = build_threat_intel_mcp_tool("https://ti.example/mcp", allowed_tools=["lookup_ip"])
    assert isinstance(tool, MCPStreamableHTTPTool)
    assert tool.name == "threat-intel"


def test_attack_kb_tool_is_stdio_mcp():
    tool = build_attack_kb_mcp_tool()
    assert isinstance(tool, MCPStdioTool)
    assert tool.name == "attack-kb"


def test_expose_agent_as_mcp_delegates_to_as_mcp_server():
    agent = MagicMock()
    agent.as_mcp_server.return_value = "server-object"
    result = expose_agent_as_mcp(agent, server_name="secops-fleet")
    assert result == "server-object"
    agent.as_mcp_server.assert_called_once()
    assert agent.as_mcp_server.call_args.kwargs["server_name"] == "secops-fleet"
