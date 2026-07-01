# src/routers/chat.py
"""Chat and health endpoints for the SecOps fleet."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..agents.registry import AgentRegistry
from ..auth.dependencies import UserContext, get_current_user
from ..clients.factory import ProjectClientFactory
from ..clients.foundry_client import FoundryClient
from ..config import Settings, get_settings
from ..models.project import Project
from ..middleware.rate_limit import rate_limit_chat
from ..persistence.repository import ProjectRepository
from ..routers.projects import get_factory, get_repo
from ..streaming.sse_router import stream_agent_run

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Request / response models
# ---------------------------------------------------------------------------


class ChatRequest(BaseModel):
    """Payload for POST /api/chat."""

    message: str
    thread_id: str | None = None
    project_id: str | None = None


# ---------------------------------------------------------------------------
# Dependency stubs — overridden in main.py via app.dependency_overrides
# ---------------------------------------------------------------------------


def get_registry() -> AgentRegistry:  # pragma: no cover
    """Placeholder; replaced by the real singleton in main.py."""
    raise NotImplementedError("get_registry dependency not wired")


def get_foundry() -> FoundryClient:  # pragma: no cover
    """Placeholder; replaced by the real singleton in main.py."""
    raise NotImplementedError("get_foundry dependency not wired")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.post("/chat", dependencies=[Depends(rate_limit_chat)])
async def chat(
    request: ChatRequest,
    user: UserContext = Depends(get_current_user),
    registry: AgentRegistry = Depends(get_registry),
    foundry: FoundryClient = Depends(get_foundry),
    settings: Settings = Depends(get_settings),
    repo: ProjectRepository = Depends(get_repo),
    factory: ProjectClientFactory = Depends(get_factory),
) -> StreamingResponse:
    """Stream an agent investigation run as Server-Sent Events.

    The frontend connects and receives a sequence of typed SSE events:
    ``agent_transfer``, ``tool_call``, ``tool_result``, ``agent_message``, ``done``.

    The request's ``project_id`` selects which project's data sources the shared
    fleet queries; the resolved per-project client bundle is passed to
    ``stream_agent_run`` (which carries it on a request-scoped ContextVar). In
    LOCAL_MODE a canned fixture stream is returned immediately.
    """
    logger.info(
        "Chat request from user=%s project=%s local_mode=%s",
        user.upn,
        request.project_id,
        settings.LOCAL_MODE,
    )

    project = await _resolve_project(request.project_id, repo, settings)
    bundle = await factory.get_bundle(project)

    if settings.LOCAL_MODE:
        return StreamingResponse(
            stream_agent_run(
                None,
                None,
                None,
                local_mode=True,
                user_message=request.message,
                bundle=bundle,
            ),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    thread = await _thread_create(foundry, request.message)

    return StreamingResponse(
        stream_agent_run(
            foundry.agents,
            thread["thread_id"],
            registry.get_id("orchestrator"),
            bundle=bundle,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _resolve_project(
    project_id: str | None,
    repo: ProjectRepository,
    settings: Settings,
) -> Project:
    """Resolve the project for a chat request.

    - explicit id → fetch or ``404``.
    - absent + non-LOCAL → ``400`` ("select a project first").
    - absent + LOCAL → the seeded "default" project.
    """
    if project_id is not None:
        project = await repo.get(project_id)
        if project is None:
            raise HTTPException(
                status_code=404, detail=f"Project {project_id!r} not found"
            )
        return project

    if not settings.LOCAL_MODE:
        raise HTTPException(status_code=400, detail="Select a project first")

    default = await repo.get("default")
    if default is None:  # pragma: no cover - LOCAL_MODE always seeds "default"
        raise HTTPException(status_code=400, detail="No default project available")
    return default


@router.get("/health")
async def health() -> dict:
    """Liveness probe — returns 200 if the process is alive."""
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


async def _thread_create(foundry: FoundryClient, message: str) -> dict:
    """Create a Foundry thread, post the user message, and return thread metadata."""
    import asyncio

    def _sync() -> dict:
        from azure.ai.agents.models import MessageRole  # type: ignore[import-untyped]

        thread = foundry.agents.threads.create()
        foundry.agents.messages.create(
            thread_id=thread.id, role=MessageRole.USER, content=message
        )
        return {"thread_id": thread.id}

    return await asyncio.to_thread(_sync)
