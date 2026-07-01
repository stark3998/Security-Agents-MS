# src/clients/app_insights_client.py
"""Application Insights client for KQL queries.

Application Insights is queried **workspace-based** via
``azure.monitor.query.aio.LogsQueryClient.query_resource(resource_id, ...)`` —
the same Kusto surface as Log Analytics, scoped to an App Insights resource id.
A classic *app-id + API-key* path is supported but secondary (not implemented
against a live endpoint here).

In ``LOCAL_MODE`` queries are table-aware, reusing the shared
``LogAnalyticsClient`` fixtures so the LOCAL_MODE attack story stays coherent
across connectors and no network call is made. There is no ``__init__(settings)``
path — App Insights is always per-project, built via :meth:`from_data_source`.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import TYPE_CHECKING

from .log_analytics_client import (
    _FIXTURE_ROWS,
    _FIXTURES_BY_TABLE,
    _PREVIEW_TABLES,
    _detect_table,
)

if TYPE_CHECKING:
    from ..models.project import DataSource

logger = logging.getLogger(__name__)


class AppInsightsClient:
    """Wraps ``azure.monitor.query.aio.LogsQueryClient`` scoped to an App Insights
    resource id via ``query_resource``.

    Mirrors :class:`LogAnalyticsClient`'s public surface (``query`` /
    ``table_exists`` / ``close``) so it can be swapped in per project.
    """

    def __init__(
        self,
        *,
        local_mode: bool,
        resource_id: str = "",
        app_id: str = "",
        preview_enabled: bool = True,
        credential: object | None = None,
    ) -> None:
        self._local_mode = local_mode
        self._resource_id = resource_id
        self._app_id = app_id
        self._preview_enabled = preview_enabled
        self._client = None

        if local_mode:
            logger.warning("LOCAL MODE ACTIVE — AppInsightsClient returning fixture data")
            return

        # Fail closed: an App Insights source must have its own resource id — never
        # silently fall back to a Log Analytics workspace id.
        if not resource_id:
            raise ValueError(
                "App Insights data source requires app_insights_resource_id"
            )

        from azure.monitor.query.aio import LogsQueryClient  # type: ignore[import-untyped]

        self._client = LogsQueryClient(credential=credential)  # type: ignore[arg-type]

    @classmethod
    def from_data_source(
        cls,
        ds: "DataSource",
        credential: object | None,
        *,
        local_mode: bool,
        preview_enabled: bool = True,
    ) -> "AppInsightsClient":
        """Build a per-project App Insights client from a :class:`DataSource`.

        *credential* is an aio credential built by
        :func:`clients.credentials.build_credential` (``None`` in ``local_mode``).
        """
        return cls(
            local_mode=local_mode,
            resource_id=ds.app_insights_resource_id or "",
            app_id=ds.app_id or "",
            preview_enabled=preview_enabled,
            credential=credential,
        )

    async def query(self, kql: str, timespan: timedelta) -> list[dict]:
        """Execute *kql* against the configured App Insights resource.

        Raises ``RuntimeError`` if the query partially fails.
        """
        if self._local_mode:
            table = _detect_table(kql)
            if table in _PREVIEW_TABLES and not self._preview_enabled:
                return []
            return _FIXTURES_BY_TABLE.get(table, _FIXTURE_ROWS)

        from azure.monitor.query import LogsQueryStatus  # type: ignore[import-untyped]

        result = await self._client.query_resource(  # type: ignore[union-attr]
            resource_id=self._resource_id,
            query=kql,
            timespan=timespan,
        )
        if result.status == LogsQueryStatus.SUCCESS:
            table = result.tables[0]
            return [dict(zip(table.columns, row)) for row in table.rows]
        raise RuntimeError(f"App Insights query failed: {result.partial_error}")

    async def table_exists(self, table: str) -> bool:
        """Return True if *table* is queryable (graceful degradation)."""
        if self._local_mode:
            if table in _PREVIEW_TABLES:
                return self._preview_enabled
            return table in _FIXTURES_BY_TABLE

        try:
            await self.query(f"{table}\n| getschema | take 1", timedelta(hours=1))
            return True
        except Exception:  # noqa: BLE001 — any failure means the table is unusable
            return False

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        if self._client is not None:
            await self._client.close()
