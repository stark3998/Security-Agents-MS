# src/models/project.py
"""Project + data-source domain models (Pydantic v2).

A *project* is a named workspace the shared agent fleet runs against. Each project
carries its own list of :class:`DataSource` configs — one per external system
(Log Analytics, Application Insights, Sentinel, Defender XDR, Entra ID/Graph) —
with per-source resource ids and credentials.

Secrets are **write-only**: :class:`DataSourceCreate` accepts a send-only
``client_secret`` that is moved to Key Vault and never persisted on the document.
Stored documents keep only a :class:`SecretRef` (a Key Vault reference).
The API boundary (``src.models.project_api``) maps these internal models to the
camelCase, nested wire shape; responses use ``ProjectView``, which drops every
secret reference and exposes only ``credential.hasSecret: bool``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ConnectorType(str, Enum):
    """The external system a data source connects to."""

    log_analytics = "log_analytics"
    app_insights = "app_insights"
    sentinel = "sentinel"
    defender = "defender"
    entra_graph = "entra_graph"


class CredentialMode(str, Enum):
    """How a data source authenticates to Azure."""

    managed_identity = "managed_identity"
    service_principal = "service_principal"


# ---------------------------------------------------------------------------
# Secret reference (never a raw secret)
# ---------------------------------------------------------------------------


class SecretRef(BaseModel):
    """A pointer to a secret stored in Azure Key Vault — never the value itself."""

    kv_secret_name: str
    kv_secret_uri: str | None = None


# ---------------------------------------------------------------------------
# Data source (stored / internal representation)
# ---------------------------------------------------------------------------


class DataSource(BaseModel):
    """One external data source belonging to a project.

    Per-type resource ids are all optional so a single model covers every
    connector; only the fields relevant to ``type`` are populated. ``secret_ref``
    is a Key Vault reference (set once the secret has been stored) — the raw
    secret never lives on this model.
    """

    id: str = Field(default_factory=lambda: uuid4().hex)
    type: ConnectorType
    display_name: str
    is_primary: bool = False
    enabled: bool = True

    # --- per-type resource ids (only the relevant ones are set) -----------
    # log_analytics / app_insights (workspace-based)
    workspace_id: str | None = None
    # sentinel
    subscription_id: str | None = None
    resource_group: str | None = None
    workspace_name: str | None = None
    # defender
    defender_api_base: str | None = None
    # app_insights (resource-scoped query / classic app-id)
    app_insights_resource_id: str | None = None
    app_id: str | None = None
    # entra_graph
    tenant_id: str | None = None

    # --- credentials ------------------------------------------------------
    credential_mode: CredentialMode = CredentialMode.managed_identity
    client_id: str | None = None
    managed_identity_client_id: str | None = None
    secret_ref: SecretRef | None = None


class DataSourceCreate(DataSource):
    """Write model for adding/updating a data source.

    Adds a **send-only** ``client_secret``: it is accepted on the wire, stored in
    Key Vault by the router, and then dropped before the document is persisted.
    It is never returned in any response (see ``project_api.ProjectView``).
    """

    client_secret: str | None = None


# ---------------------------------------------------------------------------
# Project (stored / internal representation)
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(tz=timezone.utc)


class Project(BaseModel):
    """A named workspace with its own data sources and credentials.

    ``pk`` is the Cosmos partition key. All projects currently ship with
    ``pk="project"`` (a single logical partition); the field documents the
    tenant-scoped partition migration path.
    """

    id: str = Field(default_factory=lambda: uuid4().hex)
    name: str
    description: str | None = None
    data_sources: list[DataSource] = Field(default_factory=list)
    created_by: str | None = None
    # Object id (oid) of the creating user; drives owner/admin RBAC. Kept
    # separate from ``created_by`` (which is the human-readable upn) and optional
    # so legacy/seeded documents still validate.
    owner_oid: str | None = None
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    pk: str = "project"

    def primary(self, connector_type: ConnectorType) -> DataSource | None:
        """Return the primary enabled data source for *connector_type*, if any.

        Prefers a source flagged ``is_primary``; otherwise falls back to the
        first enabled source of that type (fan-out/merge is a future extension).
        """
        candidates = [
            ds for ds in self.data_sources if ds.type == connector_type and ds.enabled
        ]
        if not candidates:
            return None
        for ds in candidates:
            if ds.is_primary:
                return ds
        return candidates[0]


# ---------------------------------------------------------------------------
# NOTE: The API boundary (camelCase, nested config/credential) lives in
# ``src.models.project_api`` — response ``*View`` models, request ``*Input``
# models, and the mapping helpers to/from the internal models above. The models
# in *this* module stay snake_case and are used by persistence, the client
# factory, and the resolver/tool logic.
# ---------------------------------------------------------------------------
