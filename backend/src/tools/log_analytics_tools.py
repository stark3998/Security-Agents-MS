# src/tools/log_analytics_tools.py
"""Safe KQL-based tool functions for Log Analytics — used by the Triage agent."""

from __future__ import annotations

import logging
from datetime import timedelta

from ..clients.context import current_bundle
from ..clients.log_analytics_client import LogAnalyticsClient

logger = logging.getLogger(__name__)

_log_analytics_client: LogAnalyticsClient | None = None

_BLOCKED_KQL_PATTERNS = ["union", "externaldata", "materialize"]


def init_log_analytics_tools(client: LogAnalyticsClient) -> None:
    """Inject the shared ``LogAnalyticsClient`` instance at application startup."""
    global _log_analytics_client
    _log_analytics_client = client


def _resolve_la() -> LogAnalyticsClient:
    """Return the per-request project client if a bundle is active, else the
    module global.

    With no bundle set (every current test + LOCAL_MODE default), this returns the
    ``init_log_analytics_tools()`` global — behaviour is unchanged.
    """
    bundle = current_bundle()
    if bundle is not None and bundle.log_analytics is not None:
        return bundle.log_analytics
    assert _log_analytics_client is not None, (
        "LogAnalyticsClient not initialised — call init_log_analytics_tools() first"
    )
    return _log_analytics_client


# ---------------------------------------------------------------------------
# KQL guard
# ---------------------------------------------------------------------------


def _guard_kql(fragment: str) -> None:
    """Raise ``ValueError`` if the KQL fragment contains dangerous operators."""
    lower = fragment.lower()
    for pattern in _BLOCKED_KQL_PATTERNS:
        if pattern in lower:
            raise ValueError(f"KQL fragment contains blocked operator: {pattern}")


# ---------------------------------------------------------------------------
# Markdown helper
# ---------------------------------------------------------------------------


def _rows_to_markdown(rows: list[dict]) -> str:
    """Format a list of dicts as a GitHub-Flavoured Markdown table.

    Returns ``"No results found."`` when *rows* is empty.
    """
    if not rows:
        return "No results found."
    headers = list(rows[0].keys())
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        cells = [str(row.get(h, "")).replace("|", "\\|") for h in headers]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Tool functions
# ---------------------------------------------------------------------------


async def safe_query_signin_logs(
    where_clause: str = "",
    hours_back: int = 24,
) -> str:
    """Run a KQL query against the SigninLogs table in Log Analytics.

    Only the WHERE clause is accepted (e.g. "UserPrincipalName == 'user@domain.com'").
    The full table query is constructed server-side.
    hours_back: number of hours to look back (max 168 = 7 days).
    """
    _guard_kql(where_clause)

    hours_back = min(hours_back, 168)

    kql = f"""SigninLogs
| where TimeGenerated >= ago({hours_back}h)
{f'| where {where_clause}' if where_clause else ''}
| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, ResultDescription, AuthenticationRequirement, ConditionalAccessStatus
| order by TimeGenerated desc
| limit 100"""

    rows = await _resolve_la().query(kql, timedelta(hours=hours_back))
    return _rows_to_markdown(rows)


async def query_security_alerts(
    severity: str | None = None,
    hours_back: int = 24,
) -> str:
    """Fetch security alerts from Log Analytics SecurityAlert table.

    severity: 'High', 'Medium', 'Low', or None for all.
    """
    hours_back = min(hours_back, 168)
    severity_filter = f'| where AlertSeverity == "{severity}"' if severity else ""

    kql = f"""SecurityAlert
| where TimeGenerated >= ago({hours_back}h)
{severity_filter}
| project TimeGenerated, AlertName, AlertSeverity, Description, Entities, RemediationSteps
| order by TimeGenerated desc
| limit 50"""

    rows = await _resolve_la().query(kql, timedelta(hours=hours_back))
    return _rows_to_markdown(rows)


async def query_mfa_events(hours_back: int = 24) -> str:
    """Detect MFA fatigue and bypass patterns.

    Identifies accounts using single-factor auth where MFA is expected, and
    users with high MFA push-denial volume in the lookback window.
    """
    hours_back = min(hours_back, 168)

    kql = f"""SigninLogs
| where TimeGenerated >= ago({hours_back}h)
| where AuthenticationRequirement == "singleFactorAuthentication"
  or (AuthenticationRequirement == "multiFactorAuthentication"
      and AuthenticationDetails has "MFA denied")
| summarize AttemptCount=count(), Users=make_set(UserPrincipalName, 20) by bin(TimeGenerated, 1h), IPAddress
| where AttemptCount > 3
| order by AttemptCount desc"""

    rows = await _resolve_la().query(kql, timedelta(hours=hours_back))
    return _rows_to_markdown(rows)
