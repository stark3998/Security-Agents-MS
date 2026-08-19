# src/routers/hunt.py
"""SSE endpoint that streams a structured threat hunt audit trail.

POST /api/hunt/start accepts a hunt objective and streams typed JSON events
as Server-Sent Events until the hunt concludes. Each ``data:`` line is a
self-contained JSON object with a ``type`` field.

No authentication is applied here — callers must wire ``get_current_user``
as a dependency if auth is required in their deployment.
"""

from __future__ import annotations

import json
import logging

from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..services.hunt_runner import HuntRunner

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Request model
# ---------------------------------------------------------------------------


class HuntRequest(BaseModel):
    """Payload for POST /api/hunt/start."""

    objective: str


# ---------------------------------------------------------------------------
# Route
# ---------------------------------------------------------------------------


@router.post("/hunt/start")
async def start_hunt(body: HuntRequest) -> StreamingResponse:
    """Stream a structured threat hunt as Server-Sent Events.

    Each event is a JSON object with a ``type`` field. Sequence per iteration:
    ``hunt_start`` → ``hypothesis_generated`` → ``tool_called`` →
    ``tool_result`` → ``hypothesis_evaluated`` → ``ioc_discovered`` (×n)
    → ``hunt_concluded``.

    The stream terminates when the hunt loop concludes (confirmed verdict with
    no pivot, or after five iterations).
    """

    async def event_stream():
        try:
            async for event in HuntRunner().run(body.objective):
                yield f"data: {json.dumps(event)}\n\n"
        except Exception as exc:
            logger.exception("Hunt stream failed")
            yield f"data: {json.dumps({'type': 'error', 'message': str(exc)})}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
