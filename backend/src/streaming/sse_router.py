# src/streaming/sse_router.py
"""Bridges the synchronous azure-ai-agents stream() context manager to an async SSE generator."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncGenerator
from typing import Any

from .event_bridge import AppSSEEvent, translate

logger = logging.getLogger(__name__)


async def stream_agent_run(
    agents_client: Any,
    thread_id: str | None,
    orchestrator_id: str | None,
    local_mode: bool = False,
) -> AsyncGenerator[str, None]:
    """Yield SSE-formatted strings from an agent run.

    In ``local_mode`` replays a canned fixture stream so the frontend works
    without Azure credentials.
    """
    if local_mode:
        async for chunk in _fixture_sse_stream():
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


async def _fixture_sse_stream() -> AsyncGenerator[str, None]:
    """Yield fixture SSE events for LOCAL_MODE development."""
    events = [
        ("agent_transfer", {"from": "OrchestratorAgent", "to": "TriageAgent"}),
        (
            "tool_call",
            {
                "tool": "query_security_alerts",
                "args": {"severity": "High", "hours_back": 24},
            },
        ),
        (
            "tool_result",
            {
                "tool": "query_security_alerts",
                "result_summary": "Found 3 high-severity alerts",
            },
        ),
        ("agent_message", {"text": "Analyzing the 3 alerts..."}),
        ("agent_transfer", {"from": "TriageAgent", "to": "ThreatIntelAgent"}),
        ("tool_call", {"tool": "get_risky_users_summary", "args": {}}),
        (
            "tool_result",
            {
                "tool": "get_risky_users_summary",
                "result_summary": "2 high-risk users identified",
            },
        ),
        (
            "done",
            {
                "response": (
                    "## Executive Summary\n\n"
                    "I analyzed sign-in events from the past 24 hours and identified 3 high-severity "
                    "security findings in your Entra ID environment. Two users show signs of account "
                    "compromise and require immediate investigation.\n\n"
                    "## Findings\n\n"
                    "| Alert ID | Severity | Description | Affected User | Verdict |\n"
                    "|---|---|---|---|---|\n"
                    "| a1b2c3 | High | Impossible Travel | user@contoso.com | True Positive |\n"
                    "| d4e5f6 | High | Brute Force Attempt | admin@contoso.com | True Positive |\n"
                    "| g7h8i9 | Medium | MFA Fatigue | user2@contoso.com | Requires Investigation |\n\n"
                    "## Recommended Actions\n\n"
                    "1. Revoke active sessions for user@contoso.com — REQUIRES HUMAN APPROVAL\n"
                    "2. Reset credentials for admin@contoso.com — REQUIRES HUMAN APPROVAL\n"
                    "3. Review MFA policy for user2@contoso.com — REQUIRES HUMAN APPROVAL"
                )
            },
        ),
    ]
    for event_type, payload in events:
        yield f"event: {event_type}\ndata: {json.dumps(payload)}\n\n"
        await asyncio.sleep(0.15)  # small delay to simulate real streaming
