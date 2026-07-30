# src/agents/mcp.py
"""Model Context Protocol (MCP) wiring for the fleet.

Two directions:

- **Client** — wrap a remote or local MCP server as a tool an agent can call,
  e.g. an external threat-intel / CVE-advisory server. Add the returned tool to
  any agent's ``tools`` list.
- **Server** — expose one of our agents (or the whole orchestrator) as an MCP
  server so other AI applications can call the fleet as a tool.
"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

from agent_framework import MCPStdioTool, MCPStreamableHTTPTool


def build_threat_intel_mcp_tool(
    url: str,
    *,
    allowed_tools: Collection[str] | None = None,
    request_timeout: int | None = 30,
) -> MCPStreamableHTTPTool:
    """Wrap a remote HTTP MCP threat-intel server as an agent tool.

    url: the MCP server's streamable-HTTP endpoint.
    allowed_tools: optional allow-list restricting which server tools are exposed.
    """
    return MCPStreamableHTTPTool(
        name="threat-intel",
        url=url,
        description="External threat-intelligence MCP server (indicators, CVE advisories).",
        allowed_tools=allowed_tools,
        request_timeout=request_timeout,
    )


def build_attack_kb_mcp_tool(command: str = "mitre-attack-mcp", args: list[str] | None = None) -> MCPStdioTool:
    """Wrap a local stdio MCP server (e.g. a MITRE ATT&CK knowledge base) as a tool.

    command: the executable that speaks MCP over stdio.
    """
    return MCPStdioTool(
        name="attack-kb",
        command=command,
        args=args or [],
        description="Local MITRE ATT&CK knowledge-base MCP server.",
    )


def expose_agent_as_mcp(agent: Any, *, server_name: str = "secops-fleet") -> Any:
    """Expose an agent as an MCP server other AI applications can connect to."""
    return agent.as_mcp_server(
        server_name=server_name,
        instructions="SecOps fleet exposed as MCP: send a security investigation request.",
    )
