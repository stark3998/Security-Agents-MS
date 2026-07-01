# src/clients/factory.py
"""Builds and caches per-project client bundles.

``get_bundle(project)`` constructs a :class:`ProjectClientBundle` from each
connector's **primary** data source, resolving service-principal secrets via the
secret provider. Bundles are cached by ``(project.id, fingerprint)`` where the
fingerprint is a SHA-256 over the resource ids + credential mode + secret ref of
every data source — so a config or secret-reference change produces a new key,
the stale bundle is evicted and ``aclose()``d, and the next call rebuilds.

``invalidate(project_id)`` drops the cached bundle (used by update/test endpoints
so secret rotations under the same reference take effect). ``aclose_all()`` closes
every cached bundle on shutdown.
"""

from __future__ import annotations

import hashlib
import logging

from ..config import Settings
from ..models.project import ConnectorType, Project
from ..models.validation import parse_allowed_hosts
from ..persistence.secrets import SecretProvider
from .app_insights_client import AppInsightsClient
from .bundle import ProjectClientBundle
from .credentials import build_credential
from .defender_client import DefenderClient
from .graph_client import GraphClient
from .log_analytics_client import LogAnalyticsClient
from .sentinel_client import SentinelClient

logger = logging.getLogger(__name__)


def _fingerprint(project: Project) -> str:
    """Return a stable SHA-256 over every data source's identity + credentials.

    Changing any resource id, credential mode, client id, or secret reference
    changes the fingerprint, forcing a bundle rebuild.
    """
    parts: list[str] = []
    for ds in sorted(project.data_sources, key=lambda d: d.id):
        parts.append(
            "|".join(
                str(x)
                for x in (
                    ds.id,
                    ds.type.value,
                    ds.enabled,
                    ds.is_primary,
                    ds.workspace_id,
                    ds.subscription_id,
                    ds.resource_group,
                    ds.workspace_name,
                    ds.defender_api_base,
                    ds.app_insights_resource_id,
                    ds.app_id,
                    ds.tenant_id,
                    ds.credential_mode.value,
                    ds.client_id,
                    ds.managed_identity_client_id,
                    ds.secret_ref.kv_secret_name if ds.secret_ref else None,
                )
            )
        )
    digest = hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
    return digest


class ProjectClientFactory:
    """Caches per-project :class:`ProjectClientBundle` instances."""

    def __init__(self, settings: Settings, secret_provider: SecretProvider) -> None:
        self._settings = settings
        self._secret_provider = secret_provider
        self._local_mode = settings.LOCAL_MODE
        self._preview_enabled = settings.AI_RUNTIME_PREVIEW_TABLES_ENABLED
        self._require_user_assigned_mi = settings.REQUIRE_USER_ASSIGNED_MI
        self._defender_allowed_hosts = parse_allowed_hosts(
            settings.AZURE_DEFENDER_ALLOWED_HOSTS
        )
        # project_id -> (fingerprint, bundle)
        self._cache: dict[str, tuple[str, ProjectClientBundle]] = {}

    async def get_bundle(self, project: Project) -> ProjectClientBundle:
        """Return the cached bundle for *project*, rebuilding it on config change."""
        fingerprint = _fingerprint(project)
        cached = self._cache.get(project.id)
        if cached is not None and cached[0] == fingerprint:
            return cached[1]

        if cached is not None:
            # Config changed — evict and close the stale bundle before rebuilding.
            await cached[1].aclose()

        bundle = await self._build_bundle(project)
        self._cache[project.id] = (fingerprint, bundle)
        return bundle

    async def invalidate(self, project_id: str) -> None:
        """Drop (and close) the cached bundle for *project_id*, if any."""
        cached = self._cache.pop(project_id, None)
        if cached is not None:
            await cached[1].aclose()

    async def aclose_all(self) -> None:
        """Close every cached bundle (call on shutdown)."""
        for _, bundle in self._cache.values():
            await bundle.aclose()
        self._cache.clear()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _build_bundle(self, project: Project) -> ProjectClientBundle:
        bundle = ProjectClientBundle(preview_enabled=self._preview_enabled)

        la_ds = project.primary(ConnectorType.log_analytics)
        if la_ds is not None:
            cred = await build_credential(
                project, la_ds, self._secret_provider,
                local_mode=self._local_mode, async_credential=True,
                require_user_assigned_mi=self._require_user_assigned_mi,
            )
            bundle.log_analytics = LogAnalyticsClient.from_data_source(
                la_ds, cred, local_mode=self._local_mode,
                preview_enabled=self._preview_enabled,
            )

        ai_ds = project.primary(ConnectorType.app_insights)
        if ai_ds is not None:
            cred = await build_credential(
                project, ai_ds, self._secret_provider,
                local_mode=self._local_mode, async_credential=True,
                require_user_assigned_mi=self._require_user_assigned_mi,
            )
            bundle.app_insights = AppInsightsClient.from_data_source(
                ai_ds, cred, local_mode=self._local_mode,
                preview_enabled=self._preview_enabled,
            )

        sentinel_ds = project.primary(ConnectorType.sentinel)
        if sentinel_ds is not None:
            cred = await build_credential(
                project, sentinel_ds, self._secret_provider,
                local_mode=self._local_mode, async_credential=False,
                require_user_assigned_mi=self._require_user_assigned_mi,
            )
            bundle.sentinel = SentinelClient.from_data_source(
                sentinel_ds, cred, local_mode=self._local_mode,
            )

        defender_ds = project.primary(ConnectorType.defender)
        if defender_ds is not None:
            cred = await build_credential(
                project, defender_ds, self._secret_provider,
                local_mode=self._local_mode, async_credential=False,
                require_user_assigned_mi=self._require_user_assigned_mi,
            )
            bundle.defender = DefenderClient.from_data_source(
                defender_ds, cred, local_mode=self._local_mode,
                allowed_hosts=self._defender_allowed_hosts,
            )

        graph_ds = project.primary(ConnectorType.entra_graph)
        if graph_ds is not None:
            cred = await build_credential(
                project, graph_ds, self._secret_provider,
                local_mode=self._local_mode, async_credential=True,
                require_user_assigned_mi=self._require_user_assigned_mi,
            )
            bundle.graph = GraphClient.from_data_source(
                graph_ds, cred, local_mode=self._local_mode,
            )

        return bundle
