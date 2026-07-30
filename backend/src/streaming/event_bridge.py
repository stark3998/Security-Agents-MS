# src/streaming/event_bridge.py
"""Translates Agent Framework streaming ``Content`` items into application SSE events."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal


@dataclass
class AppSSEEvent:
    """A normalised SSE event to be forwarded to the frontend."""

    type: Literal[
        "agent_transfer", "tool_call", "tool_result", "agent_message", "done", "approval_required"
    ]
    payload: dict


# Tools that pause for human approval (see tools/remediation_tools.py). A call to
# one of these surfaces as an ``approval_required`` event instead of a tool_call.
_APPROVAL_GATED_TOOLS = frozenset(
    {"disable_user_account", "isolate_device", "revoke_sessions"}
)


def _agent_display_name(tool_name: str) -> str:
    """Map a delegation tool name to a CamelCase agent name.

    ``call_ai_runtime_agent`` -> ``AIRuntimeAgent``;
    ``call_threat_intel_agent`` -> ``ThreatIntelAgent``.
    """
    parts = tool_name.replace("call_", "").replace("_agent", "")
    return (
        "".join(
            "AI" if p.lower() == "ai" else p.capitalize()
            for p in parts.split("_")
        )
        + "Agent"
    )


def _truncate(text: str, limit: int = 200) -> str:
    return (text[:limit] + "...") if len(text) > limit else text


def _result_text(content: Any) -> str:
    """Best-effort string for a ``function_result`` payload."""
    result = getattr(content, "result", None)
    if result is None:
        result = getattr(content, "output", None)
    return str(result) if result is not None else ""


def translate_update(update: Any, pending: dict[str, str]) -> list[AppSSEEvent]:
    """Translate one ``AgentResponseUpdate`` into zero or more SSE events.

    *pending* maps ``call_id`` -> tool name so a ``function_result`` (which
    carries only ``call_id``) can be labelled with the tool that produced it.
    Delegations to sub-agents (tool names containing ``agent``) surface as
    ``agent_transfer``; their results are suppressed (the sub-agent's own text
    already streamed as ``agent_message``).
    """
    events: list[AppSSEEvent] = []
    for content in getattr(update, "contents", None) or []:
        ctype = getattr(content, "type", None)

        if ctype == "function_call":
            name = getattr(content, "name", "") or ""
            call_id = getattr(content, "call_id", None)
            if call_id:
                pending[call_id] = name
            if "agent" in name.lower():
                events.append(
                    AppSSEEvent(
                        type="agent_transfer",
                        payload={"from": "OrchestratorAgent", "to": _agent_display_name(name)},
                    )
                )
            elif name in _APPROVAL_GATED_TOOLS:
                args = getattr(content, "arguments", None)
                events.append(
                    AppSSEEvent(
                        type="approval_required",
                        payload={"tool": name, "args": args if isinstance(args, dict) else {}},
                    )
                )
            elif name:
                args = getattr(content, "arguments", None)
                events.append(
                    AppSSEEvent(
                        type="tool_call",
                        payload={"tool": name, "args": args if isinstance(args, dict) else {}},
                    )
                )

        elif ctype == "function_result":
            call_id = getattr(content, "call_id", None)
            name = pending.get(call_id, "") if call_id else ""
            if "agent" in name.lower():
                continue
            if name:
                events.append(
                    AppSSEEvent(
                        type="tool_result",
                        payload={"tool": name, "result_summary": _truncate(_result_text(content))},
                    )
                )

        elif ctype == "text":
            text = getattr(content, "text", "") or ""
            if text:
                events.append(AppSSEEvent(type="agent_message", payload={"text": text}))

    return events
