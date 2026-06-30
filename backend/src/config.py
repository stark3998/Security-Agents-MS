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

    # AI-runtime detections may query projected/preview Log Analytics tables
    # (ASimAgentEventLogs, AADAgentRiskEvents, AADRiskyAgents) that are not yet
    # GA. When False, those signal arms are skipped and findings degrade.
    AI_RUNTIME_PREVIEW_TABLES_ENABLED: bool = True

    # JWT audience for Entra ID token validation
    ENTRA_AUDIENCE: str = ""

    # When True: skip all Azure auth; return mock data from every client
    LOCAL_MODE: bool = False


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance (created once per process)."""
    return Settings()
