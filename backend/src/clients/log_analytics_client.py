# src/clients/log_analytics_client.py
"""Azure Monitor Log Analytics client for KQL queries."""

import logging
from datetime import timedelta

from ..config import Settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# LOCAL_MODE fixture
# ---------------------------------------------------------------------------

_FIXTURE_ROWS: list[dict] = [
    {
        "TimeGenerated": "2026-06-25T08:12:00Z",
        "UserPrincipalName": "alice@contoso.com",
        "IPAddress": "203.0.113.42",
        "Location": "NG",
        "ResultType": "0",
        "ResultDescription": "Success",
        "AuthenticationRequirement": "singleFactorAuthentication",
        "ConditionalAccessStatus": "notApplied",
    },
    {
        "TimeGenerated": "2026-06-25T09:05:00Z",
        "UserPrincipalName": "bob@contoso.com",
        "IPAddress": "192.0.2.15",
        "Location": "GB",
        "ResultType": "50126",
        "ResultDescription": "Invalid username or password",
        "AuthenticationRequirement": "multiFactorAuthentication",
        "ConditionalAccessStatus": "failure",
    },
    {
        "TimeGenerated": "2026-06-25T09:30:00Z",
        "AlertName": "Brute Force Attack",
        "AlertSeverity": "High",
        "Description": "Multiple failed sign-in attempts detected",
        "Entities": "alice@contoso.com",
        "RemediationSteps": "Reset password and revoke sessions",
    },
]


class LogAnalyticsClient:
    """Wraps ``azure.monitor.query.aio.LogsQueryClient`` for async KQL execution.

    In ``LOCAL_MODE`` every query returns the same fixture rows regardless of
    the KQL string (the frontend only needs plausible data).
    """

    def __init__(self, settings: Settings) -> None:
        self._local_mode = settings.LOCAL_MODE
        self._workspace_id = settings.AZURE_LOG_ANALYTICS_WORKSPACE_ID
        self._client = None

        if settings.LOCAL_MODE:
            logger.warning("LOCAL MODE ACTIVE — LogAnalyticsClient returning fixture data")
            return

        from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]
        from azure.monitor.query.aio import LogsQueryClient  # type: ignore[import-untyped]

        self._client: LogsQueryClient | None = LogsQueryClient(  # type: ignore[assignment]
            credential=DefaultAzureCredential()
        )

    async def query(self, kql: str, timespan: timedelta) -> list[dict]:
        """Execute *kql* against the configured workspace and return rows as dicts.

        Raises ``RuntimeError`` if the query partially fails.
        """
        if self._local_mode:
            return _FIXTURE_ROWS

        from azure.monitor.query import LogsQueryStatus  # type: ignore[import-untyped]

        result = await self._client.query_workspace(  # type: ignore[union-attr]
            workspace_id=self._workspace_id,
            query=kql,
            timespan=timespan,
        )
        if result.status == LogsQueryStatus.SUCCESS:
            table = result.tables[0]
            return [dict(zip(table.columns, row)) for row in table.rows]
        raise RuntimeError(f"Log Analytics query failed: {result.partial_error}")

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        if self._client is not None:
            await self._client.close()
