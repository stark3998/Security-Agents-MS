# src/streaming/sse_router.py
"""Bridges the synchronous azure-ai-agents stream() context manager to an async SSE generator."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncGenerator
from typing import Any

from .event_bridge import AppSSEEvent, translate
from .fixtures import select_fixture_scenario

logger = logging.getLogger(__name__)


async def stream_agent_run(
    agents_client: Any,
    thread_id: str | None,
    orchestrator_id: str | None,
    local_mode: bool = False,
    user_message: str = "",
) -> AsyncGenerator[str, None]:
    """Yield SSE-formatted strings from an agent run.

    In ``local_mode`` replays a canned fixture stream (selected by *user_message*)
    so the frontend works without Azure credentials.
    """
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


async def _fixture_sse_stream(user_message: str = "") -> AsyncGenerator[str, None]:
    """Yield fixture SSE events for LOCAL_MODE development.

    The scenario is chosen from *user_message* keywords (see
    :func:`fixtures.select_fixture_scenario`).
    """
    events = select_fixture_scenario(user_message)
    for event_type, payload in events:
        yield f"event: {event_type}\ndata: {json.dumps(payload)}\n\n"
        await asyncio.sleep(0.15)  # small delay to simulate real streaming
