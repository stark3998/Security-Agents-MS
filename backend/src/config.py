# src/config.py
"""Application settings loaded from environment variables via pydantic-settings."""

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables or a .env file.

    Fields are validated at import time; missing required fields raise a
    ``ValidationError`` before the application starts.
    """

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Microsoft Foundry / Azure AI
    AZURE_FOUNDRY_PROJECT_ENDPOINT: str = ""
    AZURE_FOUNDRY_MODEL: str = "gpt-4o"

    # Entra ID (used by JWT validator and Graph client)
    AZURE_TENANT_ID: str = ""
    AZURE_CLIENT_ID: str = ""
    AZURE_CLIENT_SECRET: SecretStr = SecretStr("")

    # Log Analytics
    AZURE_LOG_ANALYTICS_WORKSPACE_ID: str = ""

    # Sentinel
    AZURE_SENTINEL_SUBSCRIPTION_ID: str = ""
    AZURE_SENTINEL_RESOURCE_GROUP: str = ""
    AZURE_SENTINEL_WORKSPACE_NAME: str = ""

    # Microsoft Defender XDR (Advanced Hunting + AlertEvidence).
    # The *_CLIENT_ID/SECRET/TENANT_ID fields fall back to the shared AZURE_*
    # credentials when left blank (a single app registration covers both).
    AZURE_DEFENDER_TENANT_ID: str = ""
    AZURE_DEFENDER_CLIENT_ID: str = ""
    AZURE_DEFENDER_CLIENT_SECRET: SecretStr = SecretStr("")
    AZURE_DEFENDER_API_BASE: str = "https://api.security.microsoft.com"

    # SSRF guard: a project's per-source ``defender_api_base`` is only honoured
    # (and only ever receives a Defender bearer token) when its host is on this
    # allowlist and it uses https. Comma-separated; defaults to the documented
    # Microsoft Defender hosts.
    AZURE_DEFENDER_ALLOWED_HOSTS: str = (
        "api.security.microsoft.com,api.securitycenter.microsoft.com"
    )

    # AI-runtime detections may query projected/preview Log Analytics tables
    # (ASimAgentEventLogs, AADAgentRiskEvents, AADRiskyAgents) that are not yet
    # GA. When False, those signal arms are skipped and findings degrade.
    AI_RUNTIME_PREVIEW_TABLES_ENABLED: bool = True

    # JWT audience for Entra ID token validation
    ENTRA_AUDIENCE: str = ""

    # Configurable scope/role enforcement (space/comma separated). After a token
    # is successfully decoded, if EITHER is non-empty the token must present at
    # least one required scope OR one required role, else 403. Both empty (the
    # default) => no enforcement (any valid token is accepted).
    ENTRA_REQUIRED_SCOPES: str = ""
    ENTRA_REQUIRED_ROLES: str = ""

    # RBAC: the app role that grants admin (all-projects) access. A user is an
    # admin iff this value is present in their token ``roles`` claim.
    ENTRA_ADMIN_ROLE: str = "admin"

    # Rate limiting (per-user sliding window). Defaults are generous and every
    # test resets the limiter (see tests/conftest.py) so nothing throttles.
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_WRITE_PER_MIN: int = 60
    RATE_LIMIT_TEST_PER_MIN: int = 20
    # The one expensive Foundry endpoint (POST /chat drives a real agent run and
    # spends tokens) gets its own tighter per-user bucket.
    RATE_LIMIT_CHAT_PER_MIN: int = 20

    # Managed-identity policy. When True, a ``managed_identity`` data source must
    # supply a ``managed_identity_client_id`` (user-assigned MI); system-assigned
    # MI is rejected at the write path (422). When False (default), both allowed.
    REQUIRE_USER_ASSIGNED_MI: bool = False

    # Production CORS allowlist (comma-separated origins). Only applied when NOT
    # LOCAL_MODE; empty (default) keeps prod locked down (no browser CORS).
    CORS_ALLOWED_ORIGINS: str = ""

    # Project metadata persistence (Azure Cosmos DB). Defaulted so existing tests
    # still validate; only required in non-LOCAL_MODE deployments.
    AZURE_COSMOS_ENDPOINT: str = ""
    AZURE_COSMOS_DATABASE: str = "secops"
    AZURE_COSMOS_CONTAINER: str = "projects"

    # Secret storage (Azure Key Vault). Defaulted for the same reason.
    AZURE_KEY_VAULT_URI: str = ""

    # When True: skip all Azure auth; return mock data from every client
    LOCAL_MODE: bool = False

    # ---- Agent Framework capability toggles (all off by default) ----
    # Observability: enable OpenTelemetry instrumentation at startup.
    ENABLE_OBSERVABILITY: bool = False
    # MCP: add a remote threat-intel MCP server as a ThreatIntelAgent tool.
    ENABLE_MCP_THREAT_INTEL: bool = False
    MCP_THREAT_INTEL_URL: str = ""
    # A2A: expose a remote partner-SOC agent as an orchestrator delegation tool.
    ENABLE_REMOTE_SOC_A2A: bool = False
    REMOTE_SOC_A2A_URL: str = ""
    # Approval-gated remediation: give the RemediationAgent write tools that
    # require analyst approval (default RemediationAgent stays read-only).
    ENABLE_APPROVAL_REMEDIATION: bool = False

    # Deployment environment. Guards against LOCAL_MODE (which disables auth +
    # RBAC and returns an all-projects admin mock user) ever running in a
    # deployed environment: LOCAL_MODE is only permitted when ENVIRONMENT is not
    # "production". Set ENVIRONMENT=development for local runs (see .env.example).
    ENVIRONMENT: str = "production"


def assert_safe_environment(settings: "Settings") -> None:
    """Fail fast if LOCAL_MODE is enabled in a deployed (production) environment.

    LOCAL_MODE disables auth entirely and returns an all-projects admin mock user;
    it must never run in production. Raises :class:`RuntimeError` at startup so a
    misconfigured Container App refuses to serve rather than exposing every route.
    """
    if settings.LOCAL_MODE and settings.ENVIRONMENT == "production":
        raise RuntimeError(
            "LOCAL_MODE must not be enabled in production; "
            "set ENVIRONMENT=development for local runs"
        )


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance (created once per process)."""
    return Settings()
