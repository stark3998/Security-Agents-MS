"""Shared pytest fixtures for SecOps Fleet backend tests."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

# ---------------------------------------------------------------------------
# Rate-limiter isolation: reset the module-level counters before every test so
# the in-app sliding-window limiter never throttles across tests.
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    from src.middleware import rate_limit

    rate_limit.reset()
    yield
    rate_limit.reset()


# ---------------------------------------------------------------------------
# RSA key pair for JWT signing in auth tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def rsa_private_key():
    """Generate a throwaway RSA private key for signing test JWTs."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def rsa_public_key(rsa_private_key):
    return rsa_private_key.public_key()


@pytest.fixture(scope="session")
def rsa_private_pem(rsa_private_key):
    return rsa_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


# ---------------------------------------------------------------------------
# Shared settings object
# ---------------------------------------------------------------------------


@pytest.fixture
def local_settings(monkeypatch):
    """Settings with LOCAL_MODE=True so no Azure calls are made."""
    monkeypatch.setenv("LOCAL_MODE", "true")
    # LOCAL_MODE is only permitted outside production (startup guard).
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("AZURE_TENANT_ID", "test-tenant")
    monkeypatch.setenv("AZURE_CLIENT_ID", "test-client")
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "test-secret")
    monkeypatch.setenv("ENTRA_AUDIENCE", "test-audience")
    monkeypatch.setenv("AZURE_LOG_ANALYTICS_WORKSPACE_ID", "test-ws")
    monkeypatch.setenv("AZURE_SENTINEL_SUBSCRIPTION_ID", "test-sub")
    monkeypatch.setenv("AZURE_SENTINEL_RESOURCE_GROUP", "test-rg")
    monkeypatch.setenv("AZURE_SENTINEL_WORKSPACE_NAME", "test-ws-name")
    monkeypatch.setenv("AZURE_FOUNDRY_PROJECT_ENDPOINT", "https://test.endpoint")

    # Reset lru_cache so the patched env vars are picked up
    from src.config import get_settings
    get_settings.cache_clear()

    from src.config import get_settings as gs
    return gs()


@pytest.fixture
def prod_settings(monkeypatch):
    """Settings with LOCAL_MODE=False for auth validation tests."""
    monkeypatch.setenv("LOCAL_MODE", "false")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("AZURE_TENANT_ID", "test-tenant-id")
    monkeypatch.setenv("AZURE_CLIENT_ID", "test-client")
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "test-secret")
    monkeypatch.setenv("ENTRA_AUDIENCE", "test-audience")
    monkeypatch.setenv("AZURE_LOG_ANALYTICS_WORKSPACE_ID", "test-ws")
    monkeypatch.setenv("AZURE_SENTINEL_SUBSCRIPTION_ID", "test-sub")
    monkeypatch.setenv("AZURE_SENTINEL_RESOURCE_GROUP", "test-rg")
    monkeypatch.setenv("AZURE_SENTINEL_WORKSPACE_NAME", "test-ws-name")
    monkeypatch.setenv("AZURE_FOUNDRY_PROJECT_ENDPOINT", "https://test.endpoint")

    from src.config import get_settings
    get_settings.cache_clear()

    from src.config import get_settings as gs
    return gs()


# ---------------------------------------------------------------------------
# Mock Log Analytics client
# ---------------------------------------------------------------------------


@pytest.fixture
def mock_log_analytics_client():
    client = AsyncMock()
    client.query = AsyncMock(return_value=[
        {
            "TimeGenerated": "2026-06-24T10:00:00Z",
            "UserPrincipalName": "alice@contoso.com",
            "IPAddress": "1.2.3.4",
            "Location": "US",
            "ResultType": "0",
            "ResultDescription": "Success",
            "AuthenticationRequirement": "multiFactorAuthentication",
            "ConditionalAccessStatus": "success",
        }
    ])
    return client


# ---------------------------------------------------------------------------
# LocalMode FastAPI test client (no lifespan Azure calls)
# ---------------------------------------------------------------------------


@pytest.fixture
def local_app_client(local_settings):
    """Sync TestClient for the FastAPI app running in LOCAL_MODE.

    In LOCAL_MODE the app uses the in-memory repository + secret provider, so no
    Cosmos/Key Vault SDK is imported. The ``azure.cosmos`` / ``azure.keyvault``
    patches (``create=True``) are belt-and-braces so an accidental real-mode
    import path can never reach Azure during tests.
    """
    with (
        patch("src.clients.foundry_client.FoundryChatClient", MagicMock(), create=True),
        patch("src.clients.graph_client.GraphServiceClient", MagicMock(), create=True),
        patch("src.clients.log_analytics_client.LogsQueryClient", MagicMock(), create=True),
        patch("src.persistence.repository.CosmosClient", MagicMock(), create=True),
        patch("src.persistence.secrets.SecretClient", MagicMock(), create=True),
        patch("src.main.get_settings", return_value=local_settings),
    ):
        from src.main import app
        with TestClient(app, raise_server_exceptions=True) as client:
            yield client


# ---------------------------------------------------------------------------
# Table-aware Log Analytics + Defender mocks for correlation / AI-runtime tools
# ---------------------------------------------------------------------------


def _build_table_aware_mock(preview_enabled: bool):
    """Return an AsyncMock LogAnalyticsClient that serves table-aware fixtures
    and records every ``query`` call (so tests can assert on the issued KQL)."""
    from src.clients import log_analytics_client as lac

    client = AsyncMock()

    async def _query(kql, _timespan):
        table = lac._detect_table(kql)
        if table in lac._PREVIEW_TABLES and not preview_enabled:
            return []
        if table in lac._PREVIEW_TABLES:
            return lac._FIXTURES_BY_TABLE.get(table, [])
        return lac._FIXTURES_BY_TABLE.get(table, lac._FIXTURE_ROWS)

    async def _table_exists(table):
        if table in lac._PREVIEW_TABLES:
            return preview_enabled
        return table in lac._FIXTURES_BY_TABLE

    client.query.side_effect = _query
    client.table_exists.side_effect = _table_exists
    return client


@pytest.fixture
def mock_table_aware_log_analytics_client():
    """LogAnalyticsClient mock with preview tables available."""
    return _build_table_aware_mock(preview_enabled=True)


@pytest.fixture
def mock_log_analytics_client_no_preview():
    """LogAnalyticsClient mock with projected/preview tables unavailable."""
    return _build_table_aware_mock(preview_enabled=False)


@pytest.fixture
def mock_defender_client():
    """DefenderClient mock serving the LOCAL_MODE Defender-for-AI fixtures."""
    from src.clients import defender_client as dc

    client = AsyncMock()

    async def _alerts(category=None):
        alerts = dc._FIXTURE_AI_ALERTS
        if category:
            alerts = [a for a in alerts if a["Category"].lower() == category.lower()]
        return alerts

    async def _evidence(alert_id):
        return dc._FIXTURE_ALERT_EVIDENCE.get(alert_id, [])

    async def _ti(value=None):
        return [i for i in dc._FIXTURE_TI_INDICATORS if i["IsActive"]]

    client.list_ai_security_alerts.side_effect = _alerts
    client.get_alert_evidence.side_effect = _evidence
    client.list_threat_intel_indicators.side_effect = _ti
    return client
