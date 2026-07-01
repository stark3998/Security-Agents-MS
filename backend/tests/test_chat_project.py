"""Tests for project resolution on the chat endpoint.

- no project_id in non-LOCAL mode → 400 ("select a project first");
- unknown project_id → 404;
- absent project_id in LOCAL_MODE → seeded default, streams fixtures.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from src.config import Settings
from src.persistence.repository import InMemoryProjectRepository
from src.routers.chat import _resolve_project


def _local_settings() -> Settings:
    return Settings(LOCAL_MODE=True)


def _prod_settings() -> Settings:
    return Settings(LOCAL_MODE=False)


# ---------------------------------------------------------------------------
# _resolve_project branches
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_no_project_id_non_local_returns_400():
    repo = InMemoryProjectRepository(_prod_settings(), seed_default=False)
    with pytest.raises(HTTPException) as exc:
        await _resolve_project(None, repo, _prod_settings())
    assert exc.value.status_code == 400
    assert "project" in exc.value.detail.lower()


@pytest.mark.asyncio
async def test_unknown_project_id_returns_404():
    repo = InMemoryProjectRepository(_prod_settings(), seed_default=False)
    with pytest.raises(HTTPException) as exc:
        await _resolve_project("ghost", repo, _prod_settings())
    assert exc.value.status_code == 404


@pytest.mark.asyncio
async def test_absent_project_id_local_falls_back_to_default():
    repo = InMemoryProjectRepository(_local_settings())
    project = await _resolve_project(None, repo, _local_settings())
    assert project.id == "default"


@pytest.mark.asyncio
async def test_explicit_project_id_is_fetched():
    settings = _local_settings()
    repo = InMemoryProjectRepository(settings)
    project = await _resolve_project("default", repo, settings)
    assert project.id == "default"


# ---------------------------------------------------------------------------
# Integration: LOCAL_MODE chat streams fixtures with no project_id
# ---------------------------------------------------------------------------


def test_chat_local_mode_streams_fixtures(local_app_client):
    resp = local_app_client.post("/api/chat", json={"message": "correlate all signals"})
    assert resp.status_code == 200
    body = resp.text
    # SSE contract intact: fixture stream ends with a done event.
    assert "event: done" in body


def test_chat_local_mode_with_explicit_project(local_app_client):
    resp = local_app_client.post(
        "/api/chat",
        json={"message": "triage", "project_id": "default"},
    )
    assert resp.status_code == 200
    assert "event: done" in resp.text


def test_chat_local_mode_unknown_project_404(local_app_client):
    resp = local_app_client.post(
        "/api/chat",
        json={"message": "triage", "project_id": "nope"},
    )
    assert resp.status_code == 404
