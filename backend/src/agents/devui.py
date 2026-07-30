# src/agents/devui.py
"""DevUI launcher — a local web UI to exercise the fleet's agents and workflows.

DevUI (``agent-framework-devui``) discovers agents/workflows and serves an
interactive UI plus an OpenAI-compatible endpoint for local testing. This is a
developer tool: run it from a script, not inside the FastAPI app.
"""

from __future__ import annotations

from typing import Any


def launch_devui(entities: list[Any], *, port: int = 8080, auto_open: bool = True) -> None:
    """Serve the given agents/workflows in the DevUI on *port* (blocking)."""
    from agent_framework.devui import serve

    serve(entities=entities, port=port, auto_open=auto_open, ui_enabled=True)


def fleet_entities(registry: Any) -> list[Any]:
    """Collect the fleet's built agents from a registry for DevUI discovery."""
    names = ("orchestrator", "triage", "threat_intel", "correlation", "ai_runtime")
    entities: list[Any] = []
    for name in names:
        try:
            entities.append(registry.get_agent(name))
        except KeyError:
            continue
    return entities
