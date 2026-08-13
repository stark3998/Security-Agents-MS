# src/routers/projects.py
"""Project + data-source CRUD API.

This router is the API boundary: it speaks the frontend's **camelCase, nested**
wire schema (``src.models.project_api`` — ``*View`` responses / ``*Input``
requests) and maps to/from the internal snake_case models
(``src.models.project``) used by persistence, the client factory, and the tools.

Secrets are write-only: a data source's ``credential.clientSecret`` is accepted
on the wire, stored in Key Vault, and dropped before the document is persisted.
Every response is a :class:`ProjectView`, which never serialises a secret — only
``credential.hasSecret: bool``.

All routes require an authenticated user (mock user in LOCAL_MODE).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response

from ..auth.dependencies import UserContext, get_current_user
from ..clients.factory import ProjectClientFactory
from ..config import Settings, get_settings
from ..middleware.rate_limit import rate_limit_test, rate_limit_write
from ..models.project import (
    ConnectorType,
    CredentialMode,
    DataSource,
    DataSourceCreate,
    Project,
    SecretRef,
)
from ..models.project_api import (
    DataSourceInput,
    ProjectInput,
    ProjectUpdateInput,
    ProjectView,
    TestConnectionResult,
    datasource_input_to_create,
    to_project_view,
)
from ..models.validation import (
    parse_allowed_hosts,
    validate_defender_api_base,
    validate_sentinel_config,
)
from ..persistence.repository import ProjectNotFoundError, ProjectRepository
from ..persistence.secrets import SecretProvider, secret_name

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Dependency stubs — overridden in main.py via app.dependency_overrides
# ---------------------------------------------------------------------------


def get_repo() -> ProjectRepository:  # pragma: no cover
    """Placeholder; replaced by the real repository in main.py."""
    raise NotImplementedError("get_repo dependency not wired")


def get_secrets() -> SecretProvider:  # pragma: no cover
    """Placeholder; replaced by the real secret provider in main.py."""
    raise NotImplementedError("get_secrets dependency not wired")


def get_factory() -> ProjectClientFactory:  # pragma: no cover
    """Placeholder; replaced by the real client factory in main.py."""
    raise NotImplementedError("get_factory dependency not wired")


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _is_admin(user: UserContext, settings: Settings) -> bool:
    """Return True iff the user holds the configured admin role."""
    return settings.ENTRA_ADMIN_ROLE in user.roles


def _authorize(project: Project, user: UserContext, settings: Settings) -> None:
    """Owner/admin authorization for a single project.

    Allowed iff the user is an admin OR owns the project (``owner_oid == oid``).
    On denial we raise **404** (not 403) so an unauthorized caller cannot even
    learn that the project exists (no existence leak).
    """
    if _is_admin(user, settings):
        return
    if project.owner_oid is not None and project.owner_oid == user.oid:
        return
    raise HTTPException(status_code=404, detail=f"Project {project.id!r} not found")


async def _require_project(
    repo: ProjectRepository,
    project_id: str,
    user: UserContext,
    settings: Settings,
) -> Project:
    """Load a project and enforce owner/admin authorization (404 on miss/denial)."""
    project = await repo.get(project_id)
    if project is None:
        raise HTTPException(status_code=404, detail=f"Project {project_id!r} not found")
    _authorize(project, user, settings)
    return project


def _validate_datasource_config(ds: DataSourceCreate, settings: Settings) -> None:
    """Reject a data source with unsafe connector config at the write path.

    Enforces (per connector type) the same rules the clients enforce defensively:
    Sentinel ARM identifiers must be well-formed; a Defender ``defender_api_base``
    must be https with an allowlisted host (SSRF / token-exfiltration guard).
    When ``REQUIRE_USER_ASSIGNED_MI`` is set, a managed-identity source must name a
    ``managed_identity_client_id`` (user-assigned MI; system-assigned rejected).
    Raises :class:`HTTPException` (422) so bad config never reaches persistence.
    """
    if (
        settings.REQUIRE_USER_ASSIGNED_MI
        and ds.credential_mode == CredentialMode.managed_identity
        and not ds.managed_identity_client_id
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "managed_identity_client_id is required "
                "(user-assigned managed identity policy is enforced)"
            ),
        )
    try:
        if ds.type == ConnectorType.sentinel:
            validate_sentinel_config(
                ds.subscription_id, ds.resource_group, ds.workspace_name
            )
        elif ds.type == ConnectorType.defender:
            base = ds.defender_api_base or "https://api.security.microsoft.com"
            validate_defender_api_base(
                base, parse_allowed_hosts(settings.AZURE_DEFENDER_ALLOWED_HOSTS)
            )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _persist_datasource_secret(
    secrets: SecretProvider,
    project_id: str,
    ds_create: DataSourceCreate,
    *,
    existing: DataSource | None = None,
) -> DataSource:
    """Build a stored :class:`DataSource` from a write model, handling the secret.

    - A new ``client_secret`` (service-principal mode) is written to Key Vault and
      referenced via :class:`SecretRef`; the raw value is never persisted.
    - When no ``client_secret`` is sent, an *existing* data source's
      :class:`SecretRef` is carried over (rotate = send new, keep = omit).
    - Switching to managed identity clears any stored secret reference.
    """
    data = ds_create.model_dump(exclude={"client_secret"})
    ds = DataSource(**data)

    if ds_create.credential_mode == CredentialMode.service_principal:
        if ds_create.client_secret:
            name = secret_name(project_id, ds.id)
            uri = await secrets.set_secret(name, ds_create.client_secret)
            ds.secret_ref = SecretRef(kv_secret_name=name, kv_secret_uri=uri)
        elif existing is not None and existing.secret_ref is not None:
            # Keep the existing secret when none is supplied on update.
            ds.secret_ref = existing.secret_ref

    return ds


# ---------------------------------------------------------------------------
# Project CRUD
# ---------------------------------------------------------------------------


@router.get("/projects", response_model=list[ProjectView], response_model_by_alias=True)
async def list_projects(
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> list[ProjectView]:
    """List projects (secrets stripped).

    Admins see every project; non-admins see only the ones they own. Filtering is
    pushed into the repository (single ``pk="project"`` partition — app-level
    authz, not partition isolation).
    """
    if _is_admin(user, settings):
        projects = await repo.list()
    else:
        projects = await repo.list(owner_oid=user.oid)
    return [to_project_view(p) for p in projects]


@router.post(
    "/projects",
    status_code=201,
    response_model=ProjectView,
    response_model_by_alias=True,
    dependencies=[Depends(rate_limit_write)],
)
async def create_project(
    body: ProjectInput,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    secrets: SecretProvider = Depends(get_secrets),
    settings: Settings = Depends(get_settings),
) -> ProjectView:
    """Create a project; store any data-source secrets in Key Vault."""
    project = Project(
        name=body.name,
        description=body.description,
        created_by=user.upn or user.oid,
        owner_oid=user.oid,
    )
    for ds_input in body.data_sources:
        ds_create = datasource_input_to_create(ds_input)
        _validate_datasource_config(ds_create, settings)
        ds = await _persist_datasource_secret(secrets, project.id, ds_create)
        project.data_sources.append(ds)

    stored = await repo.upsert(project)
    return to_project_view(stored)


@router.get(
    "/projects/{project_id}",
    response_model=ProjectView,
    response_model_by_alias=True,
)
async def get_project(
    project_id: str,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> ProjectView:
    """Return a single project (secrets stripped)."""
    project = await _require_project(repo, project_id, user, settings)
    return to_project_view(project)


@router.put(
    "/projects/{project_id}",
    response_model=ProjectView,
    response_model_by_alias=True,
    dependencies=[Depends(rate_limit_write)],
)
async def update_project(
    project_id: str,
    body: ProjectUpdateInput,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    factory: ProjectClientFactory = Depends(get_factory),
    settings: Settings = Depends(get_settings),
) -> ProjectView:
    """Update a project's mutable metadata (name/description)."""
    project = await _require_project(repo, project_id, user, settings)
    if body.name is not None:
        project.name = body.name
    if body.description is not None:
        project.description = body.description
    project.updated_at = datetime.now(tz=timezone.utc)

    stored = await repo.upsert(project)
    await factory.invalidate(project_id)
    return to_project_view(stored)


@router.delete(
    "/projects/{project_id}",
    status_code=204,
    response_class=Response,
    dependencies=[Depends(rate_limit_write)],
)
async def delete_project(
    project_id: str,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    secrets: SecretProvider = Depends(get_secrets),
    factory: ProjectClientFactory = Depends(get_factory),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Delete a project and any data-source secrets it owns."""
    project = await _require_project(repo, project_id, user, settings)
    for ds in project.data_sources:
        if ds.secret_ref is not None:
            await secrets.delete_secret(ds.secret_ref.kv_secret_name)
    try:
        await repo.delete(project_id)
    except ProjectNotFoundError as exc:  # pragma: no cover - race guard
        raise HTTPException(status_code=404, detail=f"Project {project_id!r} not found") from exc
    await factory.invalidate(project_id)
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Data-source management
# ---------------------------------------------------------------------------


@router.post(
    "/projects/{project_id}/datasources",
    status_code=201,
    response_model=ProjectView,
    response_model_by_alias=True,
    dependencies=[Depends(rate_limit_write)],
)
async def add_datasource(
    project_id: str,
    body: DataSourceInput,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    secrets: SecretProvider = Depends(get_secrets),
    factory: ProjectClientFactory = Depends(get_factory),
    settings: Settings = Depends(get_settings),
) -> ProjectView:
    """Add a data source; store its secret in Key Vault."""
    project = await _require_project(repo, project_id, user, settings)
    ds_create = datasource_input_to_create(body)
    _validate_datasource_config(ds_create, settings)
    existing = next((d for d in project.data_sources if d.id == ds_create.id), None)
    ds = await _persist_datasource_secret(
        secrets, project.id, ds_create, existing=existing
    )

    project.data_sources = [d for d in project.data_sources if d.id != ds.id]
    project.data_sources.append(ds)
    project.updated_at = datetime.now(tz=timezone.utc)

    stored = await repo.upsert(project)
    await factory.invalidate(project_id)
    return to_project_view(stored)


@router.put(
    "/projects/{project_id}/datasources/{ds_id}",
    response_model=ProjectView,
    response_model_by_alias=True,
    dependencies=[Depends(rate_limit_write)],
)
async def update_datasource(
    project_id: str,
    ds_id: str,
    body: DataSourceInput,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    secrets: SecretProvider = Depends(get_secrets),
    factory: ProjectClientFactory = Depends(get_factory),
    settings: Settings = Depends(get_settings),
) -> ProjectView:
    """Update an existing data source in place.

    ``credential.clientSecret`` is optional: present = set/rotate, absent/empty =
    keep the existing secret.
    """
    project = await _require_project(repo, project_id, user, settings)
    existing = next((d for d in project.data_sources if d.id == ds_id), None)
    if existing is None:
        raise HTTPException(status_code=404, detail=f"Data source {ds_id!r} not found")

    ds_create = datasource_input_to_create(body, ds_id=ds_id)
    _validate_datasource_config(ds_create, settings)
    ds = await _persist_datasource_secret(
        secrets, project.id, ds_create, existing=existing
    )

    project.data_sources = [d for d in project.data_sources if d.id != ds_id]
    project.data_sources.append(ds)
    project.updated_at = datetime.now(tz=timezone.utc)

    stored = await repo.upsert(project)
    await factory.invalidate(project_id)
    return to_project_view(stored)


@router.delete(
    "/projects/{project_id}/datasources/{ds_id}",
    status_code=200,
    response_model=ProjectView,
    response_model_by_alias=True,
    dependencies=[Depends(rate_limit_write)],
)
async def remove_datasource(
    project_id: str,
    ds_id: str,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    secrets: SecretProvider = Depends(get_secrets),
    factory: ProjectClientFactory = Depends(get_factory),
    settings: Settings = Depends(get_settings),
) -> ProjectView:
    """Remove a data source and delete its secret from Key Vault."""
    project = await _require_project(repo, project_id, user, settings)
    target = next((d for d in project.data_sources if d.id == ds_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Data source {ds_id!r} not found")
    if target.secret_ref is not None:
        await secrets.delete_secret(target.secret_ref.kv_secret_name)

    project.data_sources = [d for d in project.data_sources if d.id != ds_id]
    project.updated_at = datetime.now(tz=timezone.utc)

    stored = await repo.upsert(project)
    await factory.invalidate(project_id)
    return to_project_view(stored)


@router.post(
    "/projects/{project_id}/datasources/{ds_id}/test",
    dependencies=[Depends(rate_limit_test)],
)
async def test_datasource(
    project_id: str,
    ds_id: str,
    user: UserContext = Depends(get_current_user),
    repo: ProjectRepository = Depends(get_repo),
    factory: ProjectClientFactory = Depends(get_factory),
    settings: Settings = Depends(get_settings),
) -> TestConnectionResult:
    """Run a cheap probe against a single data source's connector.

    Builds the project's bundle, probes the connector matching *ds_id*, then
    invalidates the cached bundle so a subsequent run rebuilds with fresh config.
    """
    project = await _require_project(repo, project_id, user, settings)
    ds = next((d for d in project.data_sources if d.id == ds_id), None)
    if ds is None:
        raise HTTPException(status_code=404, detail=f"Data source {ds_id!r} not found")

    try:
        bundle = await factory.get_bundle(project)
        result = await _probe_connector(bundle, ds)
    except Exception as exc:  # noqa: BLE001 - surface probe failures as ok=False
        # Always log the full exception server-side (never the config values /
        # secrets themselves) regardless of environment.
        logger.warning(
            "Connection test failed for project=%s datasource=%s",
            project_id,
            ds_id,
            exc_info=True,
        )
        # Outside production, surface the real exception so local/dev debugging
        # sees the actual cause (e.g. a missing/invalid credential). In
        # production, keep the GENERIC message so error detail is never
        # disclosed to the client — connection tests exercise data-source
        # credentials directly and some SDK exceptions can echo config context.
        if settings.LOCAL_MODE or settings.ENVIRONMENT != "production":
            message = f"{type(exc).__name__}: {exc}"
        else:
            message = "Connection test failed"
        result = TestConnectionResult(ok=False, message=message)
    finally:
        await factory.invalidate(project_id)

    return result


async def _probe_connector(bundle, ds: DataSource) -> TestConnectionResult:
    """Run the lightest metadata-only reachability check for *ds*'s connector.

    Probes are deliberately schema-only / bounded and their *results are
    discarded* — the goal is to prove the connector is reachable and authorized,
    never to surface real data rows:

    - log_analytics / app_insights : ``table_exists`` issues ``getschema | take 1``
      (schema only, zero data rows).
    - sentinel                     : ``list_incidents(limit=1)`` (a single row,
      bounded; no lighter metadata endpoint exists).
    - defender                     : bounded AlertInfo hunting query; rows are not
      returned to the client (only ``ok``/``message``).
    - entra_graph                  : minimal risky-users read; rows discarded.

    The caller ({@link test_datasource}) returns only a generic ``{ok, message}``
    and logs any failure detail server-side.
    """
    if ds.type == ConnectorType.log_analytics and bundle.log_analytics is not None:
        await bundle.log_analytics.table_exists("SigninLogs")
        return TestConnectionResult(ok=True, message="Log Analytics reachable")
    if ds.type == ConnectorType.app_insights and bundle.app_insights is not None:
        await bundle.app_insights.table_exists("AppTraces")
        return TestConnectionResult(ok=True, message="Application Insights reachable")
    if ds.type == ConnectorType.sentinel and bundle.sentinel is not None:
        # Bounded to a single incident purely as a reachability check; discarded.
        await bundle.sentinel.list_incidents(limit=1)
        return TestConnectionResult(ok=True, message="Sentinel reachable")
    if ds.type == ConnectorType.defender and bundle.defender is not None:
        # Result discarded — only used to confirm the hunting API is reachable.
        await bundle.defender.list_ai_security_alerts()
        return TestConnectionResult(ok=True, message="Defender XDR reachable")
    if ds.type == ConnectorType.entra_graph and bundle.graph is not None:
        # Result discarded — reachability/authorization check only.
        await bundle.graph.get_risky_users()
        return TestConnectionResult(ok=True, message="Entra ID / Graph reachable")
    return TestConnectionResult(
        ok=False, message=f"No client available for connector {ds.type.value!r}"
    )


# Re-export wire models for the OpenAPI schema / type-sync tooling.
__all__ = ["router", "ProjectView", "DataSourceInput", "TestConnectionResult"]
