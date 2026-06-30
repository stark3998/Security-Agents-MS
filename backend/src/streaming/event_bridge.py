# src/streaming/event_bridge.py
"""Translates azure-ai-agents AgentStreamEvent values into application SSE events."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

# Imported at module level (with a fallback) so the value can be patched in
# tests; ``None`` when the SDK is absent (e.g. LOCAL_MODE), in which case
# ``translate`` short-circuits — the LOCAL_MODE fixture stream never calls it.
try:
    from azure.ai.agents.models import AgentStreamEvent  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - SDK not installed
    AgentStreamEvent = None  # type: ignore[assignment]


@dataclass
class AppSSEEvent:
    """A normalised SSE event to be forwarded to the frontend."""

    type: Literal["agent_transfer", "tool_call", "tool_result", "agent_message", "done"]
    payload: dict


def translate(event_type: Any, event_data: Any) -> AppSSEEvent | None:
    """Map a raw ``AgentStreamEvent`` + its data to an ``AppSSEEvent``.

    Returns ``None`` for events that have no meaningful frontend representation.
    """
    if AgentStreamEvent is None:
        return None

    # ------------------------------------------------------------------
    # Run step created → tool call starting OR agent routing
    # ------------------------------------------------------------------
    if event_type == AgentStreamEvent.THREAD_RUN_STEP_CREATED:
        step = event_data
        step_details = getattr(step, "step_details", None)
        tool_calls = getattr(step_details, "tool_calls", None) or []
        for tc in tool_calls:
            func = getattr(tc, "function", None)
            tool_name: str = getattr(func, "name", "") if func else ""
            if "agent" in tool_name.lower():
                # This is a routing call to a sub-agent. Build a CamelCase display
                # name with no stray spaces (e.g. call_ai_runtime_agent ->
                # "AIRuntimeAgent", call_threat_intel_agent -> "ThreatIntelAgent").
                parts = tool_name.replace("call_", "").replace("_agent", "")
                to_name = (
                    "".join(
                        "AI" if p.lower() == "ai" else p.capitalize()
                        for p in parts.split("_")
                    )
                    + "Agent"
                )
                return AppSSEEvent(
                    type="agent_transfer",
                    payload={"from": "OrchestratorAgent", "to": to_name},
                )
            if tool_name:
                return AppSSEEvent(
                    type="tool_call",
                    payload={"tool": tool_name, "args": {}},
                )

    # ------------------------------------------------------------------
    # Run step completed → tool result
    # ------------------------------------------------------------------
    elif event_type == AgentStreamEvent.THREAD_RUN_STEP_COMPLETED:
        step = event_data
        step_details = getattr(step, "step_details", None)
        tool_calls = getattr(step_details, "tool_calls", None) or []
        for tc in tool_calls:
            func = getattr(tc, "function", None)
            tool_name = getattr(func, "name", "") if func else ""
            output = getattr(func, "output", "") if func else ""
            output_str = str(output) if output else ""
            summary = (output_str[:200] + "...") if len(output_str) > 200 else output_str
            if tool_name:
                return AppSSEEvent(
                    type="tool_result",
                    payload={"tool": tool_name, "result_summary": summary},
                )

    # ------------------------------------------------------------------
    # Message delta → streaming text chunk
    # ------------------------------------------------------------------
    elif event_type == AgentStreamEvent.THREAD_MESSAGE_DELTA:
        chunk = event_data
        delta = getattr(chunk, "delta", None)
        content_parts = getattr(delta, "content", None) or []
        for part in content_parts:
            text_obj = getattr(part, "text", None)
            text_val: str = getattr(text_obj, "value", "") if text_obj else ""
            if text_val:
                return AppSSEEvent(
                    type="agent_message",
                    payload={"text": text_val},
                )

    # ------------------------------------------------------------------
    # Message completed → final full response
    # ------------------------------------------------------------------
    elif event_type == AgentStreamEvent.THREAD_MESSAGE_COMPLETED:
        msg = event_data
        text = ""
        for part in getattr(msg, "content", None) or []:
            text_obj = getattr(part, "text", None)
            if text_obj:
                text += getattr(text_obj, "value", "")
        if text:
            return AppSSEEvent(type="done", payload={"response": text})

    return None
