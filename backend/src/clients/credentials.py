# src/clients/credentials.py
"""Build an Azure credential for a project's data source.

Returns one of:
- ``None`` in LOCAL_MODE (clients short-circuit to fixtures — no network).
- a **managed identity** credential (``DefaultAzureCredential`` /
  ``ManagedIdentityCredential``) for :data:`CredentialMode.managed_identity`.
- a **service principal** credential (``ClientSecretCredential``) built from the
  Key Vault secret for :data:`CredentialMode.service_principal`.

The ``async_credential`` flag picks the aio vs sync credential class, honouring
the aio/sync split each client already uses (Log Analytics / App Insights / Graph
consume aio credentials; Sentinel / Defender invoke ``get_token`` inside
``asyncio.to_thread`` with a sync credential).
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ..models.project import CredentialMode
from ..persistence.secrets import secret_name

if TYPE_CHECKING:
    from ..models.project import DataSource, Project
    from ..persistence.secrets import SecretProvider

logger = logging.getLogger(__name__)


async def build_credential(
    project: "Project",
    ds: "DataSource",
    secret_provider: "SecretProvider",
    *,
    local_mode: bool,
    async_credential: bool = True,
    require_user_assigned_mi: bool = False,
) -> object | None:
    """Return an Azure credential for *ds*, or ``None`` in ``local_mode``.

    For service-principal mode the client secret is read back from
    *secret_provider* using ``proj-{project_id}-{datasource_id}``; it is used only
    to construct the credential and is never logged or returned.

    When *require_user_assigned_mi* is True, a managed-identity source with no
    ``managed_identity_client_id`` is rejected here (use-path enforcement of the
    ``REQUIRE_USER_ASSIGNED_MI`` policy) rather than silently falling back to
    system-assigned MI — mirroring the "validate at BOTH write and use" pattern
    the Defender/Sentinel guards follow. ``local_mode`` short-circuits first, so
    the LOCAL_MODE seeded default project (MI sources without a client id) is
    unaffected.
    """
    if local_mode:
        return None

    if ds.credential_mode == CredentialMode.service_principal:
        if not ds.client_id or not ds.tenant_id:
            raise ValueError(
                f"Service-principal data source {ds.id!r} requires client_id and tenant_id"
            )
        secret_value = None
        if ds.secret_ref is not None:
            secret_value = await secret_provider.get_secret(ds.secret_ref.kv_secret_name)
        if secret_value is None:
            secret_value = await secret_provider.get_secret(
                secret_name(project.id, ds.id)
            )
        if not secret_value:
            raise ValueError(
                f"No client secret stored for data source {ds.id!r}"
            )
        if async_credential:
            from azure.identity.aio import (  # type: ignore[import-untyped]
                ClientSecretCredential,
            )
        else:
            from azure.identity import (  # type: ignore[import-untyped]
                ClientSecretCredential,
            )
        return ClientSecretCredential(
            tenant_id=ds.tenant_id,
            client_id=ds.client_id,
            client_secret=secret_value,
        )

    # Managed identity (default).
    if async_credential:
        from azure.identity.aio import (  # type: ignore[import-untyped]
            DefaultAzureCredential,
            ManagedIdentityCredential,
        )
    else:
        from azure.identity import (  # type: ignore[import-untyped]
            DefaultAzureCredential,
            ManagedIdentityCredential,
        )

    if ds.managed_identity_client_id:
        return ManagedIdentityCredential(client_id=ds.managed_identity_client_id)
    if require_user_assigned_mi:
        raise ValueError(
            f"Managed-identity data source {ds.id!r} requires a "
            "managed_identity_client_id (user-assigned MI policy is enforced)"
        )
    return DefaultAzureCredential()
