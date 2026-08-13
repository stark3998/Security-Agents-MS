# src/models/project_api.py
"""Wire (API boundary) schema for the projects API.

This is the **camelCase, nested** shape the frontend consumes and produces
(see ``frontend/src/types/projects.ts``). It exists purely as a mapping layer at
the router edge: requests are mapped *into* the internal snake_case
:class:`~src.models.project.DataSource` / :class:`~src.models.project.Project`
models (used by persistence, the client factory, and every existing test), and
those internal models are mapped *out* to these views for responses.

SECRET SAFETY: responses (``*View``) never carry a secret — only
``credential.hasSecret`` plus a non-secret Key Vault *reference*
(``credential.keyVaultName``/``credential.secretId``: a pointer, not a
credential — reading the value still requires separate Azure RBAC). The secret
travels up only inside the send-only ``credential.clientSecret`` on
:class:`DataSourceInput`, which the router hands to the Key Vault write path
before dropping it.

Per-type ``config`` key mapping (nested wire key ↔ internal flat field):
- log_analytics : ``workspaceId``                                    ↔ ``workspace_id``
- app_insights  : ``resourceId``                                     ↔ ``app_insights_resource_id``
- sentinel      : ``subscriptionId``/``resourceGroup``/``workspaceName``
                  ↔ ``subscription_id``/``resource_group``/``workspace_name``
- defender      : ``apiBase``                                        ↔ ``defender_api_base``
- entra_graph   : ``tenantId``                                       ↔ ``tenant_id``
"""

from __future__ import annotations

from datetime import datetime
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from .project import (
    ConnectorType,
    CredentialMode,
    DataSource,
    DataSourceCreate,
    Project,
)


class _WireModel(BaseModel):
    """Base for every wire model: fields auto-alias to camelCase for both request
    parsing and response serialisation; snake_case names still populate by name."""

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)

# ---------------------------------------------------------------------------
# Per-type config key maps (wire camelCase key -> internal snake_case field)
# ---------------------------------------------------------------------------

_CONFIG_KEYS: dict[ConnectorType, dict[str, str]] = {
    ConnectorType.log_analytics: {"workspaceId": "workspace_id"},
    ConnectorType.app_insights: {"resourceId": "app_insights_resource_id"},
    ConnectorType.sentinel: {
        "subscriptionId": "subscription_id",
        "resourceGroup": "resource_group",
        "workspaceName": "workspace_name",
    },
    ConnectorType.defender: {"apiBase": "defender_api_base"},
    ConnectorType.entra_graph: {"tenantId": "tenant_id"},
}


# ---------------------------------------------------------------------------
# Response views (camelCase, nested) — secrets stripped
# ---------------------------------------------------------------------------


class CredentialView(_WireModel):
    """Non-secret credential metadata returned to clients.

    ``key_vault_name``/``secret_id`` are a *pointer* to where the secret lives —
    never the secret value. Reading the actual value still requires separate
    Azure RBAC-gated access to the vault.
    """

    mode: CredentialMode
    client_id: str | None = None
    tenant_id: str | None = None
    managed_identity_client_id: str | None = None
    has_secret: bool
    key_vault_name: str | None = None
    secret_id: str | None = None


class DataSourceView(_WireModel):
    """Response projection of an internal :class:`DataSource` — camelCase + nested
    ``config``/``credential``, never a secret."""

    id: str
    type: ConnectorType
    display_name: str
    is_primary: bool
    enabled: bool
    config: dict[str, str]
    credential: CredentialView


class ProjectView(_WireModel):
    """Response projection of an internal :class:`Project` — camelCase + nested
    data sources, no secret references anywhere."""

    id: str
    name: str
    description: str | None = None
    data_sources: list[DataSourceView]
    created_by: str | None = None
    owner_oid: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


# ---------------------------------------------------------------------------
# Request inputs (camelCase, nested) — secret send-only
# ---------------------------------------------------------------------------


class CredentialInput(_WireModel):
    """Write-only credential payload. ``clientSecret`` is send-only: present to
    set/rotate the secret, absent/empty to keep the existing one.

    ``managedIdentityClientId`` names a user-assigned managed identity; it is
    required for managed-identity sources when ``REQUIRE_USER_ASSIGNED_MI`` is on
    (system-assigned MI is rejected). Additive/optional — the wire contract is
    unchanged for existing clients."""

    mode: CredentialMode = CredentialMode.managed_identity
    client_id: str | None = None
    tenant_id: str | None = None
    managed_identity_client_id: str | None = None
    client_secret: str | None = None


class DataSourceInput(_WireModel):
    """Write model for creating/updating a data source (camelCase + nested)."""

    type: ConnectorType
    display_name: str
    is_primary: bool = False
    enabled: bool = True
    config: dict[str, str] = Field(default_factory=dict)
    credential: CredentialInput = Field(default_factory=CredentialInput)


class ProjectInput(_WireModel):
    """Write model for creating a project. ``dataSources`` is optional."""

    name: str
    description: str | None = None
    data_sources: list[DataSourceInput] = Field(default_factory=list)


class ProjectUpdateInput(_WireModel):
    """Write model for updating a project's mutable metadata."""

    name: str | None = None
    description: str | None = None


class TestConnectionResult(BaseModel):
    """Result of a per-data-source connectivity probe."""

    ok: bool
    message: str | None = None


# ---------------------------------------------------------------------------
# Mapping: internal -> view (responses)
# ---------------------------------------------------------------------------


def _config_view(ds: DataSource) -> dict[str, str]:
    """Build the per-type nested ``config`` dict from an internal data source."""
    out: dict[str, str] = {}
    for wire_key, field in _CONFIG_KEYS.get(ds.type, {}).items():
        value = getattr(ds, field, None)
        out[wire_key] = value if value is not None else ""
    return out


def _key_vault_name(kv_secret_uri: str | None) -> str | None:
    """Parse the short vault name (e.g. ``kv-entraperm-prod``) from a secret's
    full Key Vault URI's hostname. Returns ``None`` when there's no URI, and
    ``"local"`` (rather than crashing) for the LOCAL_MODE fake ``local://`` URI,
    which has no real vault to parse."""
    if not kv_secret_uri:
        return None
    parsed = urlparse(kv_secret_uri)
    if parsed.scheme == "local":
        return "local"
    if parsed.scheme == "https" and parsed.hostname:
        return parsed.hostname.removesuffix(".vault.azure.net")
    return None


def to_datasource_view(ds: DataSource) -> DataSourceView:
    """Map an internal :class:`DataSource` to a secret-free :class:`DataSourceView`."""
    return DataSourceView(
        id=ds.id,
        type=ds.type,
        display_name=ds.display_name,
        is_primary=ds.is_primary,
        enabled=ds.enabled,
        config=_config_view(ds),
        credential=CredentialView(
            mode=ds.credential_mode,
            client_id=ds.client_id,
            tenant_id=ds.tenant_id,
            managed_identity_client_id=ds.managed_identity_client_id,
            has_secret=ds.secret_ref is not None,
            key_vault_name=_key_vault_name(ds.secret_ref.kv_secret_uri) if ds.secret_ref else None,
            secret_id=ds.secret_ref.kv_secret_name if ds.secret_ref else None,
        ),
    )


def to_project_view(project: Project) -> ProjectView:
    """Map an internal :class:`Project` to a secret-free :class:`ProjectView`."""
    return ProjectView(
        id=project.id,
        name=project.name,
        description=project.description,
        data_sources=[to_datasource_view(ds) for ds in project.data_sources],
        created_by=project.created_by,
        owner_oid=project.owner_oid,
        created_at=project.created_at,
        updated_at=project.updated_at,
    )


# ---------------------------------------------------------------------------
# Mapping: input -> internal (requests)
# ---------------------------------------------------------------------------


def _apply_config(kwargs: dict[str, object], inp: DataSourceInput) -> None:
    """Copy the input's nested ``config`` into flat internal fields by type."""
    key_map = _CONFIG_KEYS.get(inp.type, {})
    for wire_key, field in key_map.items():
        if wire_key in inp.config and inp.config[wire_key] != "":
            kwargs[field] = inp.config[wire_key]


def _resolve_graph_tenant(kwargs: dict[str, object], inp: DataSourceInput) -> None:
    """For entra_graph, ``config.tenantId`` and ``credential.tenantId`` map to the
    same internal ``tenant_id``: prefer the credential's when present."""
    if inp.credential.tenant_id:
        kwargs["tenant_id"] = inp.credential.tenant_id


def datasource_input_to_create(inp: DataSourceInput, *, ds_id: str | None = None) -> DataSourceCreate:
    """Map a :class:`DataSourceInput` to an internal :class:`DataSourceCreate`.

    Nested ``config`` becomes flat fields; ``credential.clientSecret`` becomes the
    send-only ``client_secret`` the router hands to the Key Vault write path.
    ``ds_id`` pins the id on update so the existing source is replaced in place.
    """
    kwargs: dict[str, object] = {
        "type": inp.type,
        "display_name": inp.display_name,
        "is_primary": inp.is_primary,
        "enabled": inp.enabled,
        "credential_mode": inp.credential.mode,
        "client_id": inp.credential.client_id,
        "managed_identity_client_id": inp.credential.managed_identity_client_id,
        "client_secret": inp.credential.client_secret or None,
    }
    if ds_id is not None:
        kwargs["id"] = ds_id
    _apply_config(kwargs, inp)
    _resolve_graph_tenant(kwargs, inp)
    return DataSourceCreate(**kwargs)
