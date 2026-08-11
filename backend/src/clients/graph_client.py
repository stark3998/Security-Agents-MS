# src/clients/graph_client.py
"""Microsoft Graph client for Entra ID sign-in logs, risky users, and audit logs."""

import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from ..config import Settings

if TYPE_CHECKING:
    from ..models.project import DataSource

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# LOCAL_MODE fixture data
# ---------------------------------------------------------------------------

_FIXTURE_SIGNIN_LOGS: list[dict] = [
    {
        "id": "fixture-signin-001",
        "createdDateTime": "2026-06-25T08:12:00Z",
        "userPrincipalName": "alice@contoso.com",
        "ipAddress": "203.0.113.42",
        "location": {"city": "Lagos", "countryOrRegion": "NG"},
        "status": {"errorCode": 0},
        "authenticationRequirement": "multiFactorAuthentication",
    },
    {
        "id": "fixture-signin-002",
        "createdDateTime": "2026-06-25T08:13:30Z",
        "userPrincipalName": "alice@contoso.com",
        "ipAddress": "198.51.100.7",
        "location": {"city": "New York", "countryOrRegion": "US"},
        "status": {"errorCode": 0},
        "authenticationRequirement": "singleFactorAuthentication",
    },
    {
        "id": "fixture-signin-003",
        "createdDateTime": "2026-06-25T09:05:00Z",
        "userPrincipalName": "bob@contoso.com",
        "ipAddress": "192.0.2.15",
        "location": {"city": "London", "countryOrRegion": "GB"},
        "status": {"errorCode": 50126},
        "authenticationRequirement": "multiFactorAuthentication",
    },
]

_FIXTURE_RISKY_USERS: list[dict] = [
    {
        "id": "fixture-risky-001",
        "userPrincipalName": "alice@contoso.com",
        "riskLevel": "high",
        "riskState": "atRisk",
        "riskLastUpdatedDateTime": "2026-06-25T08:15:00Z",
    },
    {
        "id": "fixture-risky-002",
        "userPrincipalName": "carol@contoso.com",
        "riskLevel": "high",
        "riskState": "atRisk",
        "riskLastUpdatedDateTime": "2026-06-24T22:30:00Z",
    },
]

_FIXTURE_AUDIT_LOGS: list[dict] = [
    {
        "id": "fixture-audit-001",
        "activityDateTime": "2026-06-25T07:00:00Z",
        "activityDisplayName": "Add member to role",
        "category": "RoleManagement",
        "initiatedBy": {"user": {"userPrincipalName": "admin@contoso.com"}},
        "targetResources": [{"displayName": "Global Administrator"}],
        "result": "success",
    },
]


class GraphClient:
    """Wraps Microsoft Graph SDK calls for security-relevant data.

    In ``LOCAL_MODE`` every method returns fixture data without contacting
    the Graph API.
    """

    def __init__(self, settings: Settings) -> None:
        self._local_mode = settings.LOCAL_MODE
        self._graph = None

        if settings.LOCAL_MODE:
            logger.warning("LOCAL MODE ACTIVE — GraphClient returning fixture data")
            return

        from azure.identity import (  # type: ignore[import-untyped]
            ClientSecretCredential,
            DefaultAzureCredential,
        )
        from msgraph import GraphServiceClient  # type: ignore[import-untyped]

        tenant = settings.AZURE_TENANT_ID
        client_id = settings.AZURE_CLIENT_ID
        secret = settings.AZURE_CLIENT_SECRET.get_secret_value()
        if tenant and client_id and secret:
            credential = ClientSecretCredential(
                tenant_id=tenant, client_id=client_id, client_secret=secret
            )
        else:
            credential = DefaultAzureCredential()
        self._graph: GraphServiceClient | None = GraphServiceClient(  # type: ignore[assignment]
            credentials=credential,
            scopes=["https://graph.microsoft.com/.default"],
        )

    @classmethod
    def from_data_source(
        cls,
        ds: "DataSource",
        credential: object | None,
        *,
        local_mode: bool,
    ) -> "GraphClient":
        """Build a per-project client from a :class:`DataSource` without touching
        ``__init__(settings)``.

        *credential* is built by :func:`clients.credentials.build_credential`
        (``None`` in ``local_mode``, where the client short-circuits to fixtures).
        """
        self = cls.__new__(cls)
        self._local_mode = local_mode
        self._graph = None

        if local_mode:
            return self

        from msgraph import GraphServiceClient  # type: ignore[import-untyped]

        self._graph = GraphServiceClient(  # type: ignore[assignment]
            credentials=credential,
            scopes=["https://graph.microsoft.com/.default"],
        )
        return self

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def get_signin_logs(
        self,
        start: datetime,
        end: datetime,
        user_upn: str | None = None,
    ) -> list[dict]:
        """Fetch Entra ID sign-in logs between *start* and *end*.

        Optionally filter to a single *user_upn*.  Returns a list of plain
        dicts stripped of OData metadata fields.
        """
        if self._local_mode:
            logs = _FIXTURE_SIGNIN_LOGS
            if user_upn:
                logs = [l for l in logs if l.get("userPrincipalName") == user_upn]
            return logs

        start_str = _iso(start)
        end_str = _iso(end)
        filter_str = (
            f"createdDateTime ge {start_str} and createdDateTime le {end_str}"
        )
        if user_upn:
            filter_str += f" and userPrincipalName eq '{user_upn}'"

        from msgraph.generated.audit_logs.sign_ins.sign_ins_request_builder import (  # type: ignore[import-untyped]
            SignInsRequestBuilder,
        )
        from msgraph_core import PageIterator  # type: ignore[import-untyped]

        query_params = SignInsRequestBuilder.SignInsRequestBuilderGetQueryParameters(
            filter=filter_str,
            top=50,
        )
        request_config = SignInsRequestBuilder.SignInsRequestBuilderGetRequestConfiguration(
            query_parameters=query_params,
        )

        result = await self._graph.audit_logs.sign_ins.get(  # type: ignore[union-attr]
            request_configuration=request_config
        )
        items: list[dict] = []

        async def _page_callback(page_data) -> bool:  # type: ignore[return]
            for item in page_data:
                items.append(_strip_odata(item.__dict__))
            return True

        page_iterator = PageIterator(
            response=result,
            request_adapter=self._graph.request_adapter,  # type: ignore[union-attr]
            callback=_page_callback,
        )
        await page_iterator.iterate()
        return items

    async def get_risky_users(self, risk_level: str = "high") -> list[dict]:
        """Fetch users flagged by Entra ID Identity Protection at *risk_level*."""
        if self._local_mode:
            return [u for u in _FIXTURE_RISKY_USERS if u.get("riskLevel") == risk_level]

        from msgraph.generated.identity_protection.risky_users.risky_users_request_builder import (  # type: ignore[import-untyped]
            RiskyUsersRequestBuilder,
        )

        query_params = (
            RiskyUsersRequestBuilder.RiskyUsersRequestBuilderGetQueryParameters(
                filter=f"riskLevel eq '{risk_level}'",
                top=100,
            )
        )
        request_config = (
            RiskyUsersRequestBuilder.RiskyUsersRequestBuilderGetRequestConfiguration(
                query_parameters=query_params,
            )
        )
        result = await self._graph.identity_protection.risky_users.get(  # type: ignore[union-attr]
            request_configuration=request_config
        )
        return [_strip_odata(u.__dict__) for u in (result.value or [])]

    async def get_audit_logs(
        self,
        start: datetime,
        end: datetime,
        category: str | None = None,
    ) -> list[dict]:
        """Fetch Entra ID directory audit logs between *start* and *end*.

        Optionally filter by *category* (e.g. ``"RoleManagement"``).
        """
        if self._local_mode:
            logs = _FIXTURE_AUDIT_LOGS
            if category:
                logs = [l for l in logs if l.get("category") == category]
            return logs

        start_str = _iso(start)
        filter_str = f"activityDateTime ge {start_str} and activityDateTime le {_iso(end)}"
        if category:
            filter_str += f" and category eq '{category}'"

        from msgraph.generated.audit_logs.directory_audits.directory_audits_request_builder import (  # type: ignore[import-untyped]
            DirectoryAuditsRequestBuilder,
        )
        from msgraph_core import PageIterator  # type: ignore[import-untyped]

        query_params = (
            DirectoryAuditsRequestBuilder.DirectoryAuditsRequestBuilderGetQueryParameters(
                filter=filter_str,
                top=50,
            )
        )
        request_config = (
            DirectoryAuditsRequestBuilder.DirectoryAuditsRequestBuilderGetRequestConfiguration(
                query_parameters=query_params,
            )
        )
        result = await self._graph.audit_logs.directory_audits.get(  # type: ignore[union-attr]
            request_configuration=request_config
        )
        items: list[dict] = []

        async def _page_callback(page_data) -> bool:  # type: ignore[return]
            for item in page_data:
                items.append(_strip_odata(item.__dict__))
            return True

        page_iterator = PageIterator(
            response=result,
            request_adapter=self._graph.request_adapter,  # type: ignore[union-attr]
            callback=_page_callback,
        )
        await page_iterator.iterate()
        return items


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    """Return an ISO 8601 UTC string usable in OData filter expressions."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_odata(obj: dict) -> dict:
    """Remove OData metadata keys (those starting with ``@odata``)."""
    return {k: v for k, v in obj.items() if not k.startswith("@odata") and not k.startswith("_")}
