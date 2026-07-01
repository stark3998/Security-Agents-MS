# src/models/validation.py
"""Input validation for per-project data-source config.

These validators run in two places for defence in depth:

1. **Write path** — the projects router rejects a bad data source on
   create/update (surfaced as HTTP 4xx), so bad config never reaches persistence.
2. **Use path** — the clients re-validate defensively just before building an ARM
   URL or attaching a Defender bearer token, so even a stored/legacy document
   cannot cause SSRF, ARM path injection, or KQL injection.

All functions raise :class:`ValueError` on invalid input (matching the existing
``_guard_kql`` style); the router maps that to a 4xx response.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Sentinel ARM identifiers (interpolated into a management.azure.com URL)
# ---------------------------------------------------------------------------

_SUBSCRIPTION_ID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
_ARM_NAME_RE = re.compile(r"^[\w.\-()]{1,90}$")


def validate_subscription_id(value: str) -> str:
    """Return *value* if it is a well-formed subscription GUID, else raise."""
    if not value or not _SUBSCRIPTION_ID_RE.match(value):
        raise ValueError(f"Invalid subscription_id: {value!r}")
    return value


def validate_arm_name(value: str, field: str) -> str:
    """Return *value* if it is a safe ARM resource-group / workspace name, else raise."""
    if not value or not _ARM_NAME_RE.match(value):
        raise ValueError(f"Invalid {field}: {value!r}")
    return value


def validate_sentinel_config(
    subscription_id: str | None,
    resource_group: str | None,
    workspace_name: str | None,
) -> None:
    """Validate all three Sentinel ARM identifiers together (raises on any bad value)."""
    validate_subscription_id(subscription_id or "")
    validate_arm_name(resource_group or "", "resource_group")
    validate_arm_name(workspace_name or "", "workspace_name")


# ---------------------------------------------------------------------------
# Defender API base (SSRF + token-exfiltration guard)
# ---------------------------------------------------------------------------

# Documented Microsoft Defender hosts; overridable via
# ``Settings.AZURE_DEFENDER_ALLOWED_HOSTS``.
DEFAULT_DEFENDER_HOSTS: frozenset[str] = frozenset(
    {"api.security.microsoft.com", "api.securitycenter.microsoft.com"}
)


def parse_allowed_hosts(raw: str) -> frozenset[str]:
    """Parse a comma-separated allowlist string into a set of lowercased hosts."""
    hosts = {h.strip().lower() for h in (raw or "").split(",") if h.strip()}
    return frozenset(hosts) if hosts else DEFAULT_DEFENDER_HOSTS


def validate_defender_api_base(
    value: str,
    allowed_hosts: frozenset[str] = DEFAULT_DEFENDER_HOSTS,
) -> str:
    """Return the normalised (trailing-slash-stripped) base if it is https and its
    host is on *allowed_hosts*; otherwise raise.

    This is the SSRF / token-exfiltration guard: a Defender bearer token is only
    ever attached to a request whose host passes this check.
    """
    if not value:
        raise ValueError("defender_api_base is required")
    parsed = urlparse(value)
    if parsed.scheme != "https":
        raise ValueError(
            f"defender_api_base must use https, got scheme {parsed.scheme!r}"
        )
    host = (parsed.hostname or "").lower()
    if host not in allowed_hosts:
        raise ValueError(
            f"defender_api_base host {host!r} is not allowlisted"
        )
    return value.rstrip("/")


# ---------------------------------------------------------------------------
# KQL literal guard (values interpolated into Advanced Hunting queries)
# ---------------------------------------------------------------------------

_KQL_LITERAL_FORBIDDEN = ("'", '"', "|", ";", "`", "\n", "\r")


def validate_kql_literal(value: str, field: str) -> str:
    """Return *value* if it contains no KQL-breaking characters, else raise.

    Guards single-quoted literals interpolated into Advanced Hunting queries
    (e.g. Defender ``category`` / ``value``) against injection.
    """
    if any(ch in value for ch in _KQL_LITERAL_FORBIDDEN):
        raise ValueError(f"Invalid characters in {field}: {value!r}")
    return value
