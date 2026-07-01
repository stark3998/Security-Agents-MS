# src/persistence/repository.py
"""Project metadata persistence: Azure Cosmos DB (real) or in-memory (LOCAL_MODE).

The stored document keeps only Key Vault *references* for secrets — never raw
secret values (see :mod:`persistence.secrets`).
"""

from __future__ import annotations

import logging
from typing import Protocol, runtime_checkable

from ..config import Settings
from ..models.project import (
    ConnectorType,
    CredentialMode,
    DataSource,
    Project,
)

logger = logging.getLogger(__name__)

_PARTITION_KEY = "project"


class ProjectNotFoundError(Exception):
    """Raised when a project id cannot be found."""


@runtime_checkable
class ProjectRepository(Protocol):
    """CRUD for :class:`Project` documents."""

    async def list(self, *, owner_oid: str | None = None) -> list[Project]:
        """Return all projects, or only those owned by *owner_oid* when given."""
        ...

    async def get(self, project_id: str) -> Project | None:
        """Return a project by id, or ``None`` if absent."""
        ...

    async def upsert(self, project: Project) -> Project:
        """Insert or replace *project*; return the stored document."""
        ...

    async def delete(self, project_id: str) -> None:
        """Delete a project by id (raises :class:`ProjectNotFoundError` if absent)."""
        ...

    async def aclose(self) -> None:
        """Release any underlying resources."""
        ...


def _seed_default_project(settings: Settings) -> Project:
    """Build a "default" project mirroring today's single-environment env settings.

    Lets LOCAL_MODE (and first-run environments) work with zero Cosmos: the seeded
    project's data sources point at the same workspaces the module-global clients
    use, so ``factory.get_bundle`` reproduces current behaviour.
    """
    data_sources: list[DataSource] = [
        DataSource(
            id="default-log-analytics",
            type=ConnectorType.log_analytics,
            display_name="Default Log Analytics",
            is_primary=True,
            workspace_id=settings.AZURE_LOG_ANALYTICS_WORKSPACE_ID,
            credential_mode=CredentialMode.managed_identity,
        ),
        DataSource(
            id="default-sentinel",
            type=ConnectorType.sentinel,
            display_name="Default Sentinel",
            is_primary=True,
            subscription_id=settings.AZURE_SENTINEL_SUBSCRIPTION_ID,
            resource_group=settings.AZURE_SENTINEL_RESOURCE_GROUP,
            workspace_name=settings.AZURE_SENTINEL_WORKSPACE_NAME,
            credential_mode=CredentialMode.managed_identity,
        ),
        DataSource(
            id="default-defender",
            type=ConnectorType.defender,
            display_name="Default Defender XDR",
            is_primary=True,
            defender_api_base=settings.AZURE_DEFENDER_API_BASE,
            credential_mode=CredentialMode.managed_identity,
        ),
        DataSource(
            id="default-entra-graph",
            type=ConnectorType.entra_graph,
            display_name="Default Entra ID / Graph",
            is_primary=True,
            tenant_id=settings.AZURE_TENANT_ID,
            client_id=settings.AZURE_CLIENT_ID,
            credential_mode=CredentialMode.managed_identity,
        ),
    ]
    return Project(
        id="default",
        name="Default Project",
        description="Seeded from environment settings (LOCAL_MODE).",
        data_sources=data_sources,
        created_by="system",
        pk=_PARTITION_KEY,
    )


class InMemoryProjectRepository:
    """LOCAL_MODE project store — in-process, no network.

    Seeds a "default" project mirroring the current env settings so the fleet
    runs against it immediately.
    """

    def __init__(self, settings: Settings, *, seed_default: bool = True) -> None:
        self._store: dict[str, Project] = {}
        if seed_default:
            default = _seed_default_project(settings)
            self._store[default.id] = default

    async def list(self, *, owner_oid: str | None = None) -> list[Project]:
        projects = list(self._store.values())
        if owner_oid is not None:
            projects = [p for p in projects if p.owner_oid == owner_oid]
        return projects

    async def get(self, project_id: str) -> Project | None:
        return self._store.get(project_id)

    async def upsert(self, project: Project) -> Project:
        self._store[project.id] = project
        return project

    async def delete(self, project_id: str) -> None:
        if project_id not in self._store:
            raise ProjectNotFoundError(project_id)
        del self._store[project_id]

    async def aclose(self) -> None:  # pragma: no cover - nothing to release
        return None


class CosmosProjectRepository:
    """Azure Cosmos DB project store via ``azure.cosmos.aio``.

    Uses ``DefaultAzureCredential`` (managed identity preferred — no connection
    string in code). The container partition key is ``/pk``; all projects ship
    ``pk="project"`` (a single logical partition). Documents store only Key Vault
    references, never secret values.
    """

    def __init__(self, endpoint: str, database: str, container: str) -> None:
        from azure.cosmos.aio import CosmosClient  # type: ignore[import-untyped]
        from azure.identity.aio import (  # type: ignore[import-untyped]
            DefaultAzureCredential,
        )

        self._credential = DefaultAzureCredential()
        self._client = CosmosClient(url=endpoint, credential=self._credential)
        self._container = self._client.get_database_client(database).get_container_client(
            container
        )

    async def list(self, *, owner_oid: str | None = None) -> list[Project]:
        # Owner/admin RBAC is enforced app-side within the single ``pk="project"``
        # partition (not via partition isolation); the optional owner_oid predicate
        # simply narrows the same in-partition query for non-admin callers.
        query = "SELECT * FROM c WHERE c.pk = @pk"
        params: list[dict] = [{"name": "@pk", "value": _PARTITION_KEY}]
        if owner_oid is not None:
            query += " AND c.owner_oid = @owner_oid"
            params.append({"name": "@owner_oid", "value": owner_oid})
        items = self._container.query_items(query=query, parameters=params)
        return [Project.model_validate(item) async for item in items]

    async def get(self, project_id: str) -> Project | None:
        from azure.cosmos.exceptions import (  # type: ignore[import-untyped]
            CosmosResourceNotFoundError,
        )

        try:
            item = await self._container.read_item(
                item=project_id, partition_key=_PARTITION_KEY
            )
        except CosmosResourceNotFoundError:
            return None
        return Project.model_validate(item)

    async def upsert(self, project: Project) -> Project:
        project.pk = _PARTITION_KEY
        await self._container.upsert_item(body=project.model_dump(mode="json"))
        return project

    async def delete(self, project_id: str) -> None:
        from azure.cosmos.exceptions import (  # type: ignore[import-untyped]
            CosmosResourceNotFoundError,
        )

        try:
            await self._container.delete_item(
                item=project_id, partition_key=_PARTITION_KEY
            )
        except CosmosResourceNotFoundError as exc:
            raise ProjectNotFoundError(project_id) from exc

    async def aclose(self) -> None:
        await self._client.close()
        await self._credential.close()
