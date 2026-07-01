# src/tools/sentinel_tools.py
"""Plain async tool functions for Microsoft Sentinel — used by the ThreatIntel agent."""

from __future__ import annotations

import json
import logging

from ..clients.context import current_bundle
from ..clients.sentinel_client import SentinelClient

logger = logging.getLogger(__name__)

_sentinel_client: SentinelClient | None = None


def init_sentinel_tools(client: SentinelClient) -> None:
    """Inject the shared ``SentinelClient`` instance at application startup."""
    global _sentinel_client
    _sentinel_client = client


def _resolve_sentinel() -> SentinelClient:
    """Return the per-request project client if a bundle is active, else the
    module global (unchanged behaviour when no bundle is set)."""
    bundle = current_bundle()
    if bundle is not None and bundle.sentinel is not None:
        return bundle.sentinel
    assert _sentinel_client is not None, (
        "SentinelClient not initialised — call init_sentinel_tools() first"
    )
    return _sentinel_client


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


async def list_open_incidents(severity: str | None = None) -> str:
    """List open Microsoft Sentinel incidents.

    severity: 'High', 'Medium', 'Low', or None for all severity levels.
    Returns a Markdown table with incident details.
    """
    incidents = await _resolve_sentinel().list_incidents(severity=severity)
    rows: list[dict] = []
    for inc in incidents:
        props = inc.get("properties") or {}
        rows.append({
            "Incident ID": inc.get("name", ""),
            "Title": props.get("title", ""),
            "Severity": props.get("severity", ""),
            "Status": props.get("status", ""),
            "Created (UTC)": props.get("createdTimeUtc", ""),
            "Description": (props.get("description") or "")[:120],
        })

    return _rows_to_markdown(rows)


async def get_incident_detail(incident_id: str) -> str:
    """Get full details of a Microsoft Sentinel incident by its ID.

    Returns a formatted Markdown block with all available incident properties.
    """
    incident = await _resolve_sentinel().get_incident(incident_id)
    props = incident.get("properties") or incident

    lines = [
        f"## Incident: {incident.get('name', incident_id)}",
        "",
        f"**Title**: {props.get('title', 'N/A')}",
        f"**Severity**: {props.get('severity', 'N/A')}",
        f"**Status**: {props.get('status', 'N/A')}",
        f"**Created**: {props.get('createdTimeUtc', 'N/A')}",
        "",
        f"**Description**: {props.get('description', 'N/A')}",
        "",
        "**Raw properties:**",
        "```json",
        json.dumps(props, indent=2, default=str),
        "```",
    ]
    return "\n".join(lines)


async def get_threat_intel_indicators(keyword: str) -> str:
    """Search Microsoft Sentinel threat intelligence for indicators matching a keyword.

    keyword: IP address, domain name, hash, or any display name substring.
    Returns a Markdown table of matching indicators.
    """
    indicators = await _resolve_sentinel().list_threat_indicators(keyword=keyword)
    rows: list[dict] = []
    for ti in indicators:
        props = ti.get("properties") or {}
        rows.append({
            "Display Name": props.get("displayName", ""),
            "Type": props.get("indicatorType", ""),
            "Value": props.get("value", ""),
            "Confidence": str(props.get("confidence", "")),
            "Threat Types": ", ".join(props.get("threatTypes") or []),
        })

    return _rows_to_markdown(rows)
