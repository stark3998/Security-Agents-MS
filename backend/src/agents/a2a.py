# src/agents/a2a.py
"""Agent-to-Agent (A2A) protocol wiring.

A2A lets the fleet call — or be called by — agents that live in another process,
team, or organization over a standard protocol. Here we consume a remote
A2A-compliant agent (e.g. a partner SOC's specialist) and expose it to our
orchestrator as an ordinary delegation tool, identical to a local specialist.

Hosting our own agents as an A2A *server* uses ``A2AExecutor`` from the hosting
package — see the Hosting spoke.
"""

from __future__ import annotations

from typing import Any

from agent_framework.a2a import A2AAgent


def build_remote_soc_agent(url: str, *, name: str = "remote-soc") -> A2AAgent:
    """Connect to a remote A2A-compliant agent by URL.

    url: the remote agent's A2A endpoint (e.g. http://partner-soc:5001/).
    """
    return A2AAgent(url=url, name=name, description="Remote partner SOC specialist over A2A.")


def remote_soc_as_tool(
    url: str,
    *,
    tool_name: str = "call_remote_soc",
    description: str = "Delegate an investigation to a remote partner SOC agent over A2A.",
) -> Any:
    """Wrap a remote A2A agent as a delegation tool the orchestrator can call."""
    remote = build_remote_soc_agent(url)
    return remote.as_tool(name=tool_name, arg_name="task", description=description)
