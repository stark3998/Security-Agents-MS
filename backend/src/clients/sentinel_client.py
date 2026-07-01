# src/clients/sentinel_client.py
"""Microsoft Sentinel REST client using httpx (no async mgmt SDK available)."""

import asyncio
import logging
from typing import TYPE_CHECKING

import httpx

from ..config import Settings
from ..models.validation import validate_sentinel_config

if TYPE_CHECKING:
    from ..models.project import DataSource

logger = logging.getLogger(__name__)

_API_VERSION = "2023-02-01"

# ---------------------------------------------------------------------------
# LOCAL_MODE fixtures
# ---------------------------------------------------------------------------

_FIXTURE_INCIDENTS: list[dict] = [
    {
        "id": "fixture-inc-001",
        "name": "INCIDENT-001",
        "properties": {
            "title": "Impossible Travel Detected",
            "severity": "High",
            "status": "New",
            "description": "User alice@contoso.com signed in from Lagos and New York within 2 minutes.",
            "createdTimeUtc": "2026-06-25T08:15:00Z",
        },
    },
    {
        "id": "fixture-inc-002",
        "name": "INCIDENT-002",
        "properties": {
            "title": "Brute Force Attack",
            "severity": "High",
            "status": "Active",
            "description": "15 failed sign-in attempts against bob@contoso.com from 192.0.2.15.",
            "createdTimeUtc": "2026-06-25T09:10:00Z",
        },
    },
    {
        "id": "fixture-inc-003",
        "name": "INCIDENT-003",
        "properties": {
            "title": "MFA Fatigue Attempt",
            "severity": "Medium",
            "status": "New",
            "description": "User carol@contoso.com received 7 MFA push notifications in under 10 minutes.",
            "createdTimeUtc": "2026-06-25T09:45:00Z",
        },
    },
]

_FIXTURE_THREAT_INDICATORS: list[dict] = [
    {
        "id": "fixture-ti-001",
        "properties": {
            "displayName": "Known malicious IP 203.0.113.42",
            "indicatorType": "ipv4-addr",
            "value": "203.0.113.42",
            "confidence": 85,
            "threatTypes": ["malicious-activity"],
        },
    },
]


class SentinelClient:
    """Calls the Microsoft Sentinel REST API via ``httpx``.

    The ``azure-mgmt-securityinsight`` SDK has no async variant, so we call
    the ARM REST API directly.  A bearer token is acquired via
    ``DefaultAzureCredential`` (wrapped in ``asyncio.to_thread`` since the
    credential is synchronous).
    """

    def __init__(self, settings: Settings) -> None:
        self._local_mode = settings.LOCAL_MODE
        self._sub_id = settings.AZURE_SENTINEL_SUBSCRIPTION_ID
        self._rg = settings.AZURE_SENTINEL_RESOURCE_GROUP
        self._workspace = settings.AZURE_SENTINEL_WORKSPACE_NAME
        self._credential = None
        self._http: httpx.AsyncClient | None = None

        if settings.LOCAL_MODE:
            logger.warning("LOCAL MODE ACTIVE — SentinelClient returning fixture data")
            return

        from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]

        self._credential = DefaultAzureCredential()

    @classmethod
    def from_data_source(
        cls,
        ds: "DataSource",
        credential: object | None,
        *,
        local_mode: bool,
    ) -> "SentinelClient":
        """Build a per-project client from a :class:`DataSource` without touching
        ``__init__(settings)``.

        *credential* is a **sync** credential (its ``get_token`` is invoked inside
        ``asyncio.to_thread``); ``None`` in ``local_mode``, where the client
        short-circuits to fixtures.
        """
        self = cls.__new__(cls)
        self._local_mode = local_mode
        self._sub_id = ds.subscription_id or ""
        self._rg = ds.resource_group or ""
        self._workspace = ds.workspace_name or ""
        self._credential = None
        self._http = None

        if local_mode:
            return self

        # Fail closed at build time — these are interpolated into an ARM URL.
        validate_sentinel_config(self._sub_id, self._rg, self._workspace)
        self._credential = credential
        return self

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _base_url(self) -> str:
        # Defence in depth: re-validate before building the ARM URL, so even a
        # stored/legacy document cannot inject into management.azure.com.
        validate_sentinel_config(self._sub_id, self._rg, self._workspace)
        return (
            f"https://management.azure.com/subscriptions/{self._sub_id}"
            f"/resourceGroups/{self._rg}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{self._workspace}"
            f"/providers/Microsoft.SecurityInsights"
        )

    async def _get_token(self) -> str:
        """Return an ARM bearer token (sync SDK call wrapped in a thread)."""
        token = await asyncio.to_thread(
            self._credential.get_token,  # type: ignore[union-attr]
            "https://management.azure.com/.default",
        )
        return token.token

    def _client(self) -> httpx.AsyncClient:
        """Return the lazily-created, reused HTTP client (never in LOCAL_MODE)."""
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=30.0)
        return self._http

    async def _get(self, path: str, params: dict | None = None) -> dict:
        token = await self._get_token()
        url = self._base_url() + path
        merged_params: dict = {"api-version": _API_VERSION}
        if params:
            merged_params.update(params)
        response = await self._client().get(
            url,
            params=merged_params,
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()

    async def close(self) -> None:
        """Close the reused HTTP client if one was created."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def list_incidents(
        self,
        severity: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        """Return up to *limit* Sentinel incidents, optionally filtered by *severity*."""
        if self._local_mode:
            incidents = _FIXTURE_INCIDENTS
            if severity:
                incidents = [
                    i for i in incidents
                    if i["properties"].get("severity", "").lower() == severity.lower()
                ]
            return incidents[:limit]

        params: dict = {"$top": str(limit)}
        if severity:
            params["$filter"] = f"properties/severity eq '{severity}'"

        data = await self._get("/incidents", params=params)
        return data.get("value", [])

    async def get_incident(self, incident_id: str) -> dict:
        """Return a single Sentinel incident by *incident_id*."""
        if self._local_mode:
            for inc in _FIXTURE_INCIDENTS:
                if inc["name"] == incident_id or inc["id"] == incident_id:
                    return inc
            return {"error": f"Incident {incident_id!r} not found in fixture data"}

        return await self._get(f"/incidents/{incident_id}")

    async def list_threat_indicators(self, keyword: str) -> list[dict]:
        """Return threat intelligence indicators whose display name contains *keyword*."""
        if self._local_mode:
            kw_lower = keyword.lower()
            return [
                ti for ti in _FIXTURE_THREAT_INDICATORS
                if kw_lower in ti["properties"].get("displayName", "").lower()
                or kw_lower in ti["properties"].get("value", "").lower()
            ]

        params = {
            "$filter": f"contains(properties/displayName,'{keyword}')",
        }
        data = await self._get("/threatIntelligence/main/indicators", params=params)
        return data.get("value", [])
