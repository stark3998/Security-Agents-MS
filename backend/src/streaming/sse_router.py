# src/streaming/sse_router.py
"""Bridges the synchronous azure-ai-agents stream() context manager to an async SSE generator."""

from __future__ import annotations

import asyncio
import json
import logging
import random
from collections.abc import AsyncGenerator
from typing import TYPE_CHECKING, Any

from ..clients.context import reset_bundle, set_bundle
from .event_bridge import AppSSEEvent, translate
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
    "done": 0.05,
}
_PACING_JITTER = 0.2  # ±20% random jitter


async def stream_agent_run(
    agents_client: Any,
    thread_id: str | None,
    orchestrator_id: str | None,
    local_mode: bool = False,
    user_message: str = "",
    bundle: "ProjectClientBundle | None" = None,
) -> AsyncGenerator[str, None]:
    """Yield SSE-formatted strings from an agent run.

    In ``local_mode`` replays a canned fixture stream (selected by *user_message*)
    so the frontend works without Azure credentials.

    *bundle* is the per-project client bundle. It is set on the request-scoped
    ContextVar as the **first** action here (before any ``asyncio.create_task`` /
    ``asyncio.to_thread``, which snapshot the context) and reset in ``finally``,
    so the shared fleet's data tools resolve *this* project's clients with no
    cross-request bleed. ``bundle=None`` (the default) leaves the ContextVar
    untouched, so existing streaming tests are unchanged.
    """
    token = set_bundle(bundle)
    try:
        if local_mode:
            async for chunk in _fixture_sse_stream(user_message):
                yield chunk
            return

        loop = asyncio.get_event_loop()
        queue: asyncio.Queue[AppSSEEvent | None] = asyncio.Queue()

        def _sync_stream() -> None:
            try:
                with agents_client.runs.stream(
                    thread_id=thread_id, agent_id=orchestrator_id
                ) as stream:
                    for event_type, event_data, _ in stream:
                        app_event = translate(event_type, event_data)
                        if app_event:
                            loop.call_soon_threadsafe(queue.put_nowait, app_event)
            except Exception as exc:
                logger.error("Stream error: %s", exc, exc_info=True)
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, None)

        asyncio.create_task(asyncio.to_thread(_sync_stream))

        while True:
            event = await queue.get()
            if event is None:
                break
            yield f"event: {event.type}\ndata: {json.dumps(event.payload)}\n\n"

        yield "event: done\ndata: {}\n\n"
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
