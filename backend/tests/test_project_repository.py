"""Tests for the in-memory project repository (LOCAL_MODE persistence)."""

from __future__ import annotations

import pytest

from src.config import Settings
from src.models.project import ConnectorType, Project
from src.persistence.repository import (
    InMemoryProjectRepository,
    ProjectNotFoundError,
)


def _settings() -> Settings:
    return Settings(
        LOCAL_MODE=True,
        AZURE_LOG_ANALYTICS_WORKSPACE_ID="ws-123",
        AZURE_SENTINEL_SUBSCRIPTION_ID="sub-123",
        AZURE_SENTINEL_RESOURCE_GROUP="rg-123",
        AZURE_SENTINEL_WORKSPACE_NAME="sentinel-ws",
        AZURE_TENANT_ID="tenant-123",
    )


@pytest.mark.asyncio
async def test_seeds_default_project_mirroring_env():
    repo = InMemoryProjectRepository(_settings())
    default = await repo.get("default")

    assert default is not None
    assert default.name == "Default Project"
    la = default.primary(ConnectorType.log_analytics)
    assert la is not None and la.workspace_id == "ws-123"
    sentinel = default.primary(ConnectorType.sentinel)
    assert sentinel is not None and sentinel.subscription_id == "sub-123"


@pytest.mark.asyncio
async def test_seed_can_be_disabled():
    repo = InMemoryProjectRepository(_settings(), seed_default=False)
    assert await repo.list() == []


@pytest.mark.asyncio
async def test_upsert_get_list_delete_roundtrip():
    repo = InMemoryProjectRepository(_settings(), seed_default=False)
    project = Project(name="Acme")

    stored = await repo.upsert(project)
    assert stored.id == project.id

    got = await repo.get(project.id)
    assert got is not None and got.name == "Acme"

    all_projects = await repo.list()
    assert [p.id for p in all_projects] == [project.id]

    await repo.delete(project.id)
    assert await repo.get(project.id) is None


@pytest.mark.asyncio
async def test_delete_missing_raises():
    repo = InMemoryProjectRepository(_settings(), seed_default=False)
    with pytest.raises(ProjectNotFoundError):
        await repo.delete("nope")


@pytest.mark.asyncio
async def test_upsert_replaces_existing():
    repo = InMemoryProjectRepository(_settings(), seed_default=False)
    project = Project(name="v1")
    await repo.upsert(project)

    project.name = "v2"
    await repo.upsert(project)

    got = await repo.get(project.id)
    assert got is not None and got.name == "v2"
    assert len(await repo.list()) == 1


@pytest.mark.asyncio
async def test_list_filters_by_owner_oid():
    """The repository ``list(owner_oid=...)`` filter powers non-admin RBAC scoping."""
    repo = InMemoryProjectRepository(_settings(), seed_default=False)
    await repo.upsert(Project(name="alice-1", owner_oid="oid-alice"))
    await repo.upsert(Project(name="alice-2", owner_oid="oid-alice"))
    await repo.upsert(Project(name="bob-1", owner_oid="oid-bob"))

    alice = await repo.list(owner_oid="oid-alice")
    assert {p.name for p in alice} == {"alice-1", "alice-2"}

    # No filter => all projects (admin path).
    assert len(await repo.list()) == 3
