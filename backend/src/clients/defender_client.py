# src/clients/defender_client.py
"""Microsoft Defender XDR client (Advanced Hunting + AlertEvidence) via httpx.

Mirrors ``SentinelClient``: the management SDK has no async surface for the
M365 Defender Advanced Hunting API, so we call the REST endpoint directly. A
bearer token is acquired via ``DefaultAzureCredential`` / ``ClientSecretCredential``
(wrapped in ``asyncio.to_thread`` since credentials are synchronous).

In ``LOCAL_MODE`` every method returns fixture data — Defender-for-AI alerts,
their AlertEvidence (model file hashes, IPs), and threat-intel indicators — that
match the shared LOCAL_MODE attack story used by ``LogAnalyticsClient``.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import TYPE_CHECKING

import httpx

from ..config import Settings
from ..models.validation import (
    DEFAULT_DEFENDER_HOSTS,
    validate_defender_api_base,
    validate_kql_literal,
)

if TYPE_CHECKING:
    from ..models.project import DataSource

logger = logging.getLogger(__name__)

_TOKEN_SCOPE = "https://api.security.microsoft.com/.default"
_ALERT_ID_RE = re.compile(r"^[A-Za-z0-9\-]+$")

_MODEL_HASH = "b4d5e6f7b4d5e6f7b4d5e6f7b4d5e6f7b4d5e6f7b4d5e6f7b4d5e6f7b4d5e6f7"
_PROMPT_HASH = "7f3a9c1b2d4e5f607f3a9c1b2d4e5f607f3a9c1b2d4e5f607f3a9c1b2d4e5f60"

# ---------------------------------------------------------------------------
# LOCAL_MODE fixtures (Defender-for-AI alerts + evidence + TI)
# ---------------------------------------------------------------------------

_FIXTURE_AI_ALERTS: list[dict] = [
    {
        "SystemAlertId": "ai-alert-001",
        "AlertName": "Prompt injection attempt detected (Defender for AI)",
        "AlertSeverity": "High",
        "Category": "PromptInjection",
        "ProductName": "Defender for AI Services",
        "CompromisedEntity": "secops-genai-agent",
        "Tactics": "InitialAccess, Exfiltration",
        "Techniques": "AML.T0051, AML.T0054",
        "Description": "Model received instructions attempting to override its system prompt.",
        "PromptHash": _PROMPT_HASH,
        "RemoteIP": "203.0.113.42",
        "AccountUpn": "carol@contoso.com",
        "TimeGenerated": "2026-06-30T13:05:30Z",
    },
    {
        "SystemAlertId": "ai-alert-002",
        "AlertName": "Malicious / unsanctioned model deployment",
        "AlertSeverity": "High",
        "Category": "MaliciousModel",
        "ProductName": "Defender for AI Services",
        "CompromisedEntity": "llama-uploaded-v2",
        "Tactics": "Persistence, DefenseEvasion",
        "Techniques": "AML.T0010, AML.T0020",
        "Description": "An unsanctioned model with a known-malicious file hash was deployed.",
        "PromptHash": "",
        "RemoteIP": "203.0.113.42",
        "AccountUpn": "carol@contoso.com",
        "TimeGenerated": "2026-06-30T13:10:00Z",
    },
]

_FIXTURE_ALERT_EVIDENCE: dict[str, list[dict]] = {
    "ai-alert-001": [
        {
            "AlertId": "ai-alert-001",
            "EntityType": "Ip",
            "EvidenceRole": "Impacted",
            "RemoteIP": "203.0.113.42",
            "AccountUpn": "carol@contoso.com",
            "AdditionalFields": '{"ThreatIntelMatch": true}',
        },
        {
            "AlertId": "ai-alert-001",
            "EntityType": "User",
            "EvidenceRole": "Related",
            "AccountUpn": "carol@contoso.com",
            "AdditionalFields": '{"FailedSignIns": 3}',
        },
    ],
    "ai-alert-002": [
        {
            "AlertId": "ai-alert-002",
            "EntityType": "File",
            "EvidenceRole": "Impacted",
            "FileName": "llama-uploaded-v2.gguf",
            "SHA256": _MODEL_HASH,
            "DeviceName": "aoai-prod-eastus",
            "AdditionalFields": '{"Registry": "unsanctioned"}',
        },
    ],
}

_FIXTURE_TI_INDICATORS: list[dict] = [
    {
        "ObservableType": "ipv4-addr",
        "ObservableValue": "203.0.113.42",
        "ConfidenceScore": 85,
        "ThreatType": "malicious-activity",
        "IsActive": True,
        "SourceSystem": "Defender TI",
    },
    {
        "ObservableType": "file-sha256",
        "ObservableValue": _MODEL_HASH,
        "ConfidenceScore": 90,
        "ThreatType": "malware",
        "IsActive": True,
        "SourceSystem": "Defender TI",
    },
]


class DefenderClient:
    """Calls the Microsoft Defender XDR Advanced Hunting REST API via ``httpx``."""

    def __init__(self, settings: Settings) -> None:
        self._local_mode = settings.LOCAL_MODE
        self._api_base = settings.AZURE_DEFENDER_API_BASE.rstrip("/")
        self._allowed_hosts = DEFAULT_DEFENDER_HOSTS
        self._credential = None
        self._http: httpx.AsyncClient | None = None

        if settings.LOCAL_MODE:
            logger.warning("LOCAL MODE ACTIVE — DefenderClient returning fixture data")
            return

        tenant = settings.AZURE_DEFENDER_TENANT_ID or settings.AZURE_TENANT_ID
        client_id = settings.AZURE_DEFENDER_CLIENT_ID or settings.AZURE_CLIENT_ID
        secret = settings.AZURE_DEFENDER_CLIENT_SECRET.get_secret_value() or (
            settings.AZURE_CLIENT_SECRET.get_secret_value()
        )

        from azure.identity import (  # type: ignore[import-untyped]
            ClientSecretCredential,
            DefaultAzureCredential,
        )

        if tenant and client_id and secret:
            self._credential = ClientSecretCredential(
                tenant_id=tenant, client_id=client_id, client_secret=secret
            )
        else:
            self._credential = DefaultAzureCredential()

    @classmethod
    def from_data_source(
        cls,
        ds: "DataSource",
        credential: object | None,
        *,
        local_mode: bool,
        allowed_hosts: frozenset[str] = DEFAULT_DEFENDER_HOSTS,
    ) -> "DefenderClient":
        """Build a per-project client from a :class:`DataSource` without touching
        ``__init__(settings)``.

        *credential* is a **sync** credential (its ``get_token`` is invoked inside
        ``asyncio.to_thread``); ``None`` in ``local_mode``, where the client
        short-circuits to fixtures.

        The ``defender_api_base`` is validated against *allowed_hosts* (https +
        allowlisted host) so a Defender bearer token can never be attached to an
        attacker-controlled or metadata endpoint (SSRF / token exfiltration).
        """
        self = cls.__new__(cls)
        self._local_mode = local_mode
        self._allowed_hosts = allowed_hosts
        self._credential = None
        self._http = None

        if local_mode:
            # No token is ever attached in LOCAL_MODE; keep a benign default base.
            self._api_base = (
                ds.defender_api_base or "https://api.security.microsoft.com"
            ).rstrip("/")
            return self

        base = ds.defender_api_base or "https://api.security.microsoft.com"
        # Fail closed at build time — rejects a bad stored/legacy base too.
        self._api_base = validate_defender_api_base(base, allowed_hosts)
        self._credential = credential
        return self

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _get_token(self) -> str:
        token = await asyncio.to_thread(
            self._credential.get_token,  # type: ignore[union-attr]
            _TOKEN_SCOPE,
        )
        return token.token

    def _client(self) -> httpx.AsyncClient:
        """Return the lazily-created, reused HTTP client (never in LOCAL_MODE)."""
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=60.0)
        return self._http

    async def run_hunting_query(self, kql: str) -> list[dict]:
        """Run an Advanced Hunting KQL query and return the result rows."""
        if self._local_mode:
            # Pick a fixture set by sniffing the query intent.
            lowered = kql.lower()
            if "alertevidence" in lowered:
                rows: list[dict] = []
                for evidence in _FIXTURE_ALERT_EVIDENCE.values():
                    rows.extend(evidence)
                return rows
            return _FIXTURE_AI_ALERTS

        # Defence in depth: re-validate the host before minting/attaching a token,
        # so even a stored/legacy base can never exfiltrate a Defender token.
        base = validate_defender_api_base(self._api_base, self._allowed_hosts)

        token = await self._get_token()
        response = await self._client().post(
            f"{base}/api/advancedhunting/run",
            json={"Query": kql},
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json().get("Results", [])

    async def close(self) -> None:
        """Close the reused HTTP client if one was created."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def list_ai_security_alerts(self, category: str | None = None) -> list[dict]:
        """Return Defender-for-AI security alerts, optionally filtered by *category*."""
        if category:
            validate_kql_literal(category, "category")

        if self._local_mode:
            alerts = _FIXTURE_AI_ALERTS
            if category:
                alerts = [
                    a for a in alerts
                    if a.get("Category", "").lower() == category.lower()
                ]
            return alerts

        category_filter = (
            f"| where Category == '{category}'" if category else ""
        )
        kql = (
            "AlertInfo\n"
            "| where TimeGenerated >= ago(24h)\n"
            "| where ServiceSource has 'Defender for AI' "
            "or Category in ('PromptInjection','MaliciousModel')\n"
            f"{category_filter}\n"
            "| limit 200"
        )
        return await self.run_hunting_query(kql)

    async def get_alert_evidence(self, alert_id: str) -> list[dict]:
        """Return AlertEvidence rows (file hashes, IPs, accounts) for *alert_id*."""
        if not _ALERT_ID_RE.match(alert_id):
            raise ValueError(f"Invalid alert_id: {alert_id!r}")

        if self._local_mode:
            return _FIXTURE_ALERT_EVIDENCE.get(alert_id, [])

        kql = (
            "AlertEvidence\n"
            f"| where AlertId == '{alert_id}'\n"
            "| limit 200"
        )
        return await self.run_hunting_query(kql)

    async def list_threat_intel_indicators(self, value: str | None = None) -> list[dict]:
        """Return active threat-intel indicators, optionally filtered by *value*."""
        if value:
            validate_kql_literal(value, "value")

        if self._local_mode:
            indicators = [i for i in _FIXTURE_TI_INDICATORS if i.get("IsActive")]
            if value:
                indicators = [
                    i for i in indicators
                    if value.lower() in str(i.get("ObservableValue", "")).lower()
                ]
            return indicators

        value_filter = (
            f"| where ObservableValue == '{value}'" if value else ""
        )
        kql = (
            "ThreatIntelIndicators\n"
            "| where IsActive == true\n"
            f"{value_filter}\n"
            "| limit 200"
        )
        return await self.run_hunting_query(kql)
