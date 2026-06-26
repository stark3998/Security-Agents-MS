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
    """Sync TestClient for the FastAPI app running in LOCAL_MODE."""
    # Patch all Azure SDK instantiations so imports don't fail
    with (
        patch("src.clients.foundry_client.AgentsClient", MagicMock()),
        patch("src.clients.graph_client.GraphServiceClient", MagicMock()),
        patch("src.clients.log_analytics_client.LogsQueryClient", MagicMock()),
        patch("src.main.get_settings", return_value=local_settings),
    ):
        from src.main import app
        with TestClient(app, raise_server_exceptions=True) as client:
            yield client
