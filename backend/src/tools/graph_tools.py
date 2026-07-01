# src/tools/graph_tools.py
"""Plain async tool functions for Microsoft Graph data — used by the Triage and ThreatIntel agents."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from ..clients.context import current_bundle
from ..clients.graph_client import GraphClient

logger = logging.getLogger(__name__)

# Module-level client, injected at startup via init_graph_tools()
_graph_client: GraphClient | None = None


def init_graph_tools(client: GraphClient) -> None:
    """Inject the shared ``GraphClient`` instance at application startup."""
    global _graph_client
    _graph_client = client


def _resolve_graph() -> GraphClient:
    """Return the per-request project client if a bundle is active, else the
    module global (unchanged behaviour when no bundle is set)."""
    bundle = current_bundle()
    if bundle is not None and bundle.graph is not None:
        return bundle.graph
    assert _graph_client is not None, "GraphClient not initialised — call init_graph_tools() first"
    return _graph_client


# ---------------------------------------------------------------------------
# Markdown helpers
# ---------------------------------------------------------------------------


def _rows_to_markdown(rows: list[dict]) -> str:
    """Format a list of dicts as a GitHub-Flavoured Markdown table.

    Returns ``"No results found."`` when *rows* is empty.
    """
    if not rows:
        return "No results found."
    headers = list(rows[0].keys())
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        cells = [str(row.get(h, "")).replace("|", "\\|") for h in headers]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Tool functions
# ---------------------------------------------------------------------------


async def get_signin_logs_for_range(
    start_iso: str,
    end_iso: str,
    user_upn: str | None = None,
) -> str:
    """Fetch Entra ID sign-in logs for a time range. Returns a Markdown table (max 50 rows).

    start_iso and end_iso must be ISO 8601 format, e.g. '2026-06-24T00:00:00Z'.
    Optionally filter to a single user by providing user_upn.
    """
    start = datetime.fromisoformat(start_iso.replace("Z", "+00:00")).replace(tzinfo=timezone.utc)
    end = datetime.fromisoformat(end_iso.replace("Z", "+00:00")).replace(tzinfo=timezone.utc)

    logs = await _resolve_graph().get_signin_logs(start, end, user_upn=user_upn)
    logs = logs[:50]

    rows: list[dict] = []
    for entry in logs:
        location = entry.get("location") or {}
        if isinstance(location, dict):
            loc_str = f"{location.get('city', '')}, {location.get('countryOrRegion', '')}".strip(", ")
        else:
            loc_str = str(location)

        status = entry.get("status") or {}
        result = "Success" if (status.get("errorCode") == 0 if isinstance(status, dict) else True) else f"Error {status.get('errorCode', '') if isinstance(status, dict) else status}"

        rows.append({
            "Time (UTC)": entry.get("createdDateTime", ""),
            "User": entry.get("userPrincipalName", ""),
            "IP Address": entry.get("ipAddress", ""),
            "Location": loc_str,
            "Result": result,
            "Auth Method": entry.get("authenticationRequirement", ""),
        })

    return _rows_to_markdown(rows)


async def get_risky_users_summary() -> str:
    """Fetch users flagged as high-risk by Entra ID Identity Protection. Returns a Markdown table."""
    users = await _resolve_graph().get_risky_users(risk_level="high")
    rows = [
        {
            "User": u.get("userPrincipalName", ""),
            "Risk Level": u.get("riskLevel", ""),
            "Risk State": u.get("riskState", ""),
            "Last Updated": u.get("riskLastUpdatedDateTime", ""),
        }
        for u in users
    ]
    return _rows_to_markdown(rows)


async def get_privilege_audit_logs(start_iso: str, end_iso: str) -> str:
    """Fetch Entra ID audit logs for privileged actions (role assignments, app permission grants,
    conditional access changes). Returns a Markdown table.

    start_iso and end_iso must be ISO 8601 format, e.g. '2026-06-24T00:00:00Z'.
    """
    start = datetime.fromisoformat(start_iso.replace("Z", "+00:00")).replace(tzinfo=timezone.utc)
    end = datetime.fromisoformat(end_iso.replace("Z", "+00:00")).replace(tzinfo=timezone.utc)

    graph = _resolve_graph()
    # Privileged categories to fetch
    all_entries: list[dict] = []
    for category in ("RoleManagement", "ApplicationManagement", "Policy"):
        entries = await graph.get_audit_logs(start, end, category=category)
        all_entries.extend(entries)

    rows: list[dict] = []
    for entry in all_entries:
        initiated_by = entry.get("initiatedBy") or {}
        actor = ""
        if isinstance(initiated_by, dict):
            user_info = initiated_by.get("user") or {}
            if isinstance(user_info, dict):
                actor = user_info.get("userPrincipalName", "")

        target_resources = entry.get("targetResources") or []
        target = ", ".join(
            r.get("displayName", "") for r in target_resources if isinstance(r, dict)
        )

        rows.append({
            "Time (UTC)": entry.get("activityDateTime", ""),
            "Action": entry.get("activityDisplayName", ""),
            "Category": entry.get("category", ""),
            "Actor": actor,
            "Target": target,
            "Result": entry.get("result", ""),
        })

    return _rows_to_markdown(rows)
