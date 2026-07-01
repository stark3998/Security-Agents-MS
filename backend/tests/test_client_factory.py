"""Tests for ProjectClientFactory: bundle build, cache hit, fingerprint rebuild,
invalidate — all in LOCAL_MODE (no network)."""

from __future__ import annotations

import pytest

from src.clients.factory import ProjectClientFactory, _fingerprint
from src.config import Settings
from src.models.project import (
    ConnectorType,
    CredentialMode,
    DataSource,
    Project,
)
from src.persistence.secrets import InMemorySecretProvider


def _settings() -> Settings:
    return Settings(LOCAL_MODE=True)


def _project(workspace_id: str = "ws-1") -> Project:
    return Project(
        name="P",
        data_sources=[
            DataSource(
                id="la-1",
                type=ConnectorType.log_analytics,
                display_name="LA",
                is_primary=True,
                workspace_id=workspace_id,
            ),
            DataSource(
                id="sentinel-1",
                type=ConnectorType.sentinel,
                display_name="Sentinel",
                is_primary=True,
                subscription_id="sub",
                resource_group="rg",
                workspace_name="ws",
            ),
        ],
    )


@pytest.mark.asyncio
async def test_build_bundle_populates_primary_clients():
    factory = ProjectClientFactory(_settings(), InMemorySecretProvider())
    bundle = await factory.get_bundle(_project())

    assert bundle.log_analytics is not None
    assert bundle.sentinel is not None
    # No app_insights / defender / graph primary in this project.
    assert bundle.app_insights is None
    assert bundle.defender is None


@pytest.mark.asyncio
async def test_cache_hit_returns_same_bundle():
    factory = ProjectClientFactory(_settings(), InMemorySecretProvider())
    project = _project()

    first = await factory.get_bundle(project)
    second = await factory.get_bundle(project)
    assert first is second  # same fingerprint → cached instance


@pytest.mark.asyncio
async def test_fingerprint_change_rebuilds_bundle():
    factory = ProjectClientFactory(_settings(), InMemorySecretProvider())
    project = _project(workspace_id="ws-1")
    first = await factory.get_bundle(project)

    # Mutating a resource id changes the fingerprint → new bundle.
    project.data_sources[0].workspace_id = "ws-2"
    second = await factory.get_bundle(project)
    assert first is not second


def test_fingerprint_reflects_credential_mode_and_secret_ref():
    p1 = _project()
    p2 = _project()
    assert _fingerprint(p1) == _fingerprint(p2)

    p2.data_sources[0].credential_mode = CredentialMode.service_principal
    assert _fingerprint(p1) != _fingerprint(p2)


@pytest.mark.asyncio
async def test_invalidate_drops_cache():
    factory = ProjectClientFactory(_settings(), InMemorySecretProvider())
    project = _project()

    first = await factory.get_bundle(project)
    await factory.invalidate(project.id)
    second = await factory.get_bundle(project)
    assert first is not second  # rebuilt after invalidate


@pytest.mark.asyncio
async def test_aclose_all_clears_cache():
    factory = ProjectClientFactory(_settings(), InMemorySecretProvider())
    await factory.get_bundle(_project())
    await factory.aclose_all()
    assert factory._cache == {}


# ---------------------------------------------------------------------------
# Managed-identity policy enforced at the credential-build (use) path (Fix 3)
# ---------------------------------------------------------------------------


def _mi_ds(client_id: str | None = None) -> DataSource:
    return DataSource(
        id="mi-1",
        type=ConnectorType.log_analytics,
        display_name="MI LA",
        is_primary=True,
        workspace_id="ws-mi",
        credential_mode=CredentialMode.managed_identity,
        managed_identity_client_id=client_id,
    )


@pytest.mark.asyncio
async def test_build_credential_rejects_system_mi_when_policy_on():
    """Policy on + MI source without a client id → build_credential raises."""
    from src.clients.credentials import build_credential

    project = Project(name="P", data_sources=[_mi_ds()])
    with pytest.raises(ValueError, match="requires a managed_identity_client_id"):
        await build_credential(
            project,
            _mi_ds(),
            InMemorySecretProvider(),
            local_mode=False,
            require_user_assigned_mi=True,
        )


@pytest.mark.asyncio
async def test_build_credential_accepts_user_mi_when_policy_on():
    """Policy on + MI source WITH a client id → returns a credential (no raise).

    Constructing ManagedIdentityCredential is lazy (no network call)."""
    from src.clients.credentials import build_credential

    project = Project(name="P", data_sources=[_mi_ds("uami-id")])
    cred = await build_credential(
        project,
        _mi_ds("uami-id"),
        InMemorySecretProvider(),
        local_mode=False,
        require_user_assigned_mi=True,
    )
    assert cred is not None


@pytest.mark.asyncio
async def test_build_credential_policy_off_falls_back_to_system_mi():
    """Policy off + MI source without a client id → falls back (DefaultAzureCredential)."""
    from src.clients.credentials import build_credential

    project = Project(name="P", data_sources=[_mi_ds()])
    cred = await build_credential(
        project,
        _mi_ds(),
        InMemorySecretProvider(),
        local_mode=False,
        require_user_assigned_mi=False,
    )
    assert cred is not None


@pytest.mark.asyncio
async def test_build_credential_local_mode_short_circuits_before_policy():
    """LOCAL_MODE returns None before the MI policy is ever evaluated.

    Confirms the seeded default project (MI sources without a client id) is
    unaffected even if the policy flag is on."""
    from src.clients.credentials import build_credential

    project = Project(name="P", data_sources=[_mi_ds()])
    cred = await build_credential(
        project,
        _mi_ds(),
        InMemorySecretProvider(),
        local_mode=True,
        require_user_assigned_mi=True,
    )
    assert cred is None
