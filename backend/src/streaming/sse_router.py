# src/streaming/sse_router.py
"""Streams an Agent Framework agent run to the frontend as Server-Sent Events."""

from __future__ import annotations

import asyncio
import json
import logging
import random
from collections.abc import AsyncGenerator
from typing import TYPE_CHECKING, Any

from ..clients.context import reset_bundle, set_bundle
from .event_bridge import translate_update
from .fixtures import select_fixture_scenario

if TYPE_CHECKING:
    from ..clients.bundle import ProjectClientBundle

logger = logging.getLogger(__name__)

# Per-event-type base pacing (seconds) for the LOCAL_MODE fixture stream.
# agent_message is fast so the final report "types out"; the others hold a beat
# so transfers/tool calls read as deliberate. Jitter is applied on top.
_EVENT_PACING: dict[str, float] = {
    "agent_transfer": 0.12,
    "tool_call": 0.18,
    "tool_result": 0.12,
    "agent_message": 0.03,
    "approval_required": 0.2,
    "done": 0.05,
}
_PACING_JITTER = 0.2  # ±20% random jitter


async def stream_agent_run(
    orchestrator_agent: Any,
    user_message: str = "",
    local_mode: bool = False,
    bundle: "ProjectClientBundle | None" = None,
) -> AsyncGenerator[str, None]:
    """Yield SSE-formatted strings from an orchestrator agent run.

    In ``local_mode`` replays a canned fixture stream (selected by *user_message*)
    so the frontend works without Azure credentials.

    *bundle* is the per-project client bundle. It is set on the request-scoped
    ContextVar as the **first** action here (before ``agent.run`` spawns any tool
    tasks, which snapshot the context) and reset in ``finally``, so the shared
    fleet's data tools resolve *this* project's clients with no cross-request
    bleed. ``bundle=None`` (the default) leaves the ContextVar untouched.
    """
    token = set_bundle(bundle)
    try:
        if local_mode:
            async for chunk in _fixture_sse_stream(user_message):
                yield chunk
            return

        pending: dict[str, str] = {}
        full_text: list[str] = []

        try:
            async for update in orchestrator_agent.run(user_message, stream=True):
                for event in translate_update(update, pending):
                    if event.type == "agent_message":
                        full_text.append(event.payload["text"])
                    yield f"event: {event.type}\ndata: {json.dumps(event.payload)}\n\n"
        except Exception as exc:  # surface a clean stream end on failure
            logger.error("Agent run error: %s", exc, exc_info=True)
            yield f"event: error\ndata: {json.dumps({'message': str(exc)})}\n\n"

        yield f"event: done\ndata: {json.dumps({'response': ''.join(full_text)})}\n\n"
    finally:
        reset_bundle(token)


async def _fixture_sse_stream(user_message: str = "") -> AsyncGenerator[str, None]:
    """Yield fixture SSE events for LOCAL_MODE development.

    The scenario is chosen from *user_message* keywords (see
    :func:`fixtures.select_fixture_scenario`).
    """
    events = select_fixture_scenario(user_message)
    for event_type, payload in events:
        yield f"event: {event_type}\ndata: {json.dumps(payload)}\n\n"
        base = _EVENT_PACING.get(event_type, 0.12)
        delay = base * random.uniform(1 - _PACING_JITTER, 1 + _PACING_JITTER)
        await asyncio.sleep(delay)  # per-event-type pacing + jitter for a lifelike demo


async def _fixture_sse_stream(user_message: str = "") -> AsyncGenerator[str, None]:
    """Yield fixture SSE events for LOCAL_MODE development.

    The scenario is chosen from *user_message* keywords (see
    :func:`fixtures.select_fixture_scenario`).
    """
    events = select_fixture_scenario(user_message)
    for event_type, payload in events:
        yield f"event: {event_type}\ndata: {json.dumps(payload)}\n\n"
        base = _EVENT_PACING.get(event_type, 0.12)
        delay = base * random.uniform(1 - _PACING_JITTER, 1 + _PACING_JITTER)
        await asyncio.sleep(delay)  # per-event-type pacing + jitter for a lifelike demo
