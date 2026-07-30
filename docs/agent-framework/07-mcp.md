# 07 — MCP (Model Context Protocol)

## What it is

MCP is an open standard for connecting agents to external tools and data. The
framework supports both directions:

- **Client** — wrap a remote or local MCP server as a tool the agent can call
  (`MCPStreamableHTTPTool` for HTTP, `MCPStdioTool` for a local stdio process).
- **Server** — expose one of our agents as an MCP server (`agent.as_mcp_server()`)
  so other AI applications can call the fleet.

## When to use it

- **Client** — reuse an existing tool ecosystem (threat-intel/CVE servers, GitHub
  advisories, a MITRE ATT&CK KB) without re-implementing those tools.
- **Server** — let other teams' agents invoke your fleet as a standard tool.

## When not to

- Don't wrap a one-file Python function as an MCP server — just pass the callable
  as a tool. MCP earns its keep for cross-process / cross-vendor reuse.
- Be deliberate with `approval_mode` and `allowed_tools` on MCP tools — a remote
  server can expose more than you want the model to call.

## Advantages

- Standard protocol → portable, language-agnostic tool reuse.
- Progressive disclosure (`use_progressive_disclosure`) keeps large tool catalogs
  out of the prompt until needed.
- Server exposure makes the fleet composable by any MCP-aware client.

## Disadvantages

- Network dependency and auth to manage (`header_provider`, API keys, PAT).
- Server-initiated sampling needs guardrails (`sampling_approval_callback`).

## How our fleet uses it

[mcp.py](../../backend/src/agents/mcp.py):

- `build_threat_intel_mcp_tool(url, allowed_tools=...)` → `MCPStreamableHTTPTool`
  for a remote threat-intel server; add it to any agent's `tools`.
- `build_attack_kb_mcp_tool(command)` → `MCPStdioTool` for a local MITRE ATT&CK KB.
- `expose_agent_as_mcp(agent)` → `agent.as_mcp_server(server_name="secops-fleet")`.

```python
tool = build_threat_intel_mcp_tool("https://ti.example/mcp", allowed_tools=["lookup_ip"])
triage = client.as_agent(name="TriageAgent", instructions=..., tools=[*local_tools, tool])
```

Coverage: [test_mcp.py](../../backend/tests/test_mcp.py).
