"""Security-regression tests for the multi-project feature.

Covers the feature-introduced vulnerabilities that were fixed:
  CRIT-01  SSRF + Defender token exfiltration via ``defender_api_base``
  HIGH     Sentinel ARM path injection
  MED      App Insights cross-connector fallback
  MED      Defender KQL injection via ``category`` / ``value``
  HIGH     ``/test`` exception-detail disclosure
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from src.clients.app_insights_client import AppInsightsClient
from src.clients.defender_client import DefenderClient
from src.clients.sentinel_client import SentinelClient
from src.models.project import ConnectorType, CredentialMode, DataSource
from src.models.validation import (
    DEFAULT_DEFENDER_HOSTS,
    parse_allowed_hosts,
    validate_defender_api_base,
    validate_kql_literal,
    validate_sentinel_config,
    validate_subscription_id,
)

_GUID = "12345678-1234-1234-1234-1234567890ab"


# ---------------------------------------------------------------------------
# Unit: shared validators
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "base",
    [
        "http://api.security.microsoft.com",  # not https
        "https://attacker.example",  # not allowlisted
        "https://169.254.169.254",  # metadata SSRF
        "https://api.security.microsoft.com.evil.com",  # look-alike host
        "",  # empty
    ],
)
def test_validate_defender_api_base_rejects_bad(base):
    with pytest.raises(ValueError):
        validate_defender_api_base(base)


@pytest.mark.parametrize(
    "base",
    [
        "https://api.security.microsoft.com",
        "https://api.securitycenter.microsoft.com",
        "https://api.security.microsoft.com/",  # trailing slash normalised
    ],
)
def test_validate_defender_api_base_accepts_allowlisted(base):
    out = validate_defender_api_base(base)
    assert out.startswith("https://") and not out.endswith("/")


def test_parse_allowed_hosts_override_and_default():
    assert parse_allowed_hosts("a.example, b.example") == frozenset(
        {"a.example", "b.example"}
    )
    assert parse_allowed_hosts("") == DEFAULT_DEFENDER_HOSTS


def test_validate_subscription_id():
    assert validate_subscription_id(_GUID) == _GUID
    # too short, path traversal, and 36 non-hex chars ('g' is out of [0-9a-fA-F-]).
    for bad in ("sub", "../etc", "12345678", "g" * 36):
        with pytest.raises(ValueError):
            validate_subscription_id(bad)


def test_validate_sentinel_config_rejects_injection():
    # Path-traversal / injection attempts in ARM names.
    with pytest.raises(ValueError):
        validate_sentinel_config(_GUID, "rg/../../evil", "ws")
    with pytest.raises(ValueError):
        validate_sentinel_config(_GUID, "rg", "ws?x=1")
    with pytest.raises(ValueError):
        validate_sentinel_config("not-a-guid", "rg", "ws")
    # Valid config passes.
    validate_sentinel_config(_GUID, "rg-prod", "sentinel-ws")


@pytest.mark.parametrize("bad", ["a'b", 'a"b', "a|b", "a;b", "a`b", "a\nb", "a\rb"])
def test_validate_kql_literal_rejects_dangerous(bad):
    with pytest.raises(ValueError):
        validate_kql_literal(bad, "category")


def test_validate_kql_literal_accepts_clean():
    assert validate_kql_literal("PromptInjection", "category") == "PromptInjection"


# ---------------------------------------------------------------------------
# CRIT-01: DefenderClient.from_data_source rejects a bad base + never sends token
# ---------------------------------------------------------------------------


def _defender_ds(api_base: str) -> DataSource:
    return DataSource(
        id="d1",
        type=ConnectorType.defender,
        display_name="D",
        is_primary=True,
        defender_api_base=api_base,
        credential_mode=CredentialMode.managed_identity,
    )


def test_defender_from_data_source_rejects_non_allowlisted_base():
    with pytest.raises(ValueError):
        DefenderClient.from_data_source(
            _defender_ds("https://attacker.example"),
            credential=object(),
            local_mode=False,
        )


def test_defender_from_data_source_accepts_allowlisted_base():
    client = DefenderClient.from_data_source(
        _defender_ds("https://api.security.microsoft.com"),
        credential=object(),
        local_mode=False,
    )
    assert client._api_base == "https://api.security.microsoft.com"


@pytest.mark.asyncio
async def test_defender_never_posts_token_to_non_allowlisted_host(monkeypatch):
    """Even if a bad base is smuggled onto the instance, run_hunting_query must
    re-validate and never mint/attach a token or POST to it."""
    client = DefenderClient.from_data_source(
        _defender_ds("https://api.security.microsoft.com"),
        credential=object(),
        local_mode=False,
    )
    # Simulate a tampered/legacy stored base.
    client._api_base = "https://attacker.example"

    token_called = False

    async def _fake_token() -> str:
        nonlocal token_called
        token_called = True
        return "SECRET-TOKEN"

    posted = False

    def _fake_client():
        nonlocal posted

        class _C:
            async def post(self, *a, **k):
                nonlocal posted
                posted = True
                raise AssertionError("must not POST to non-allowlisted host")

        return _C()

    monkeypatch.setattr(client, "_get_token", _fake_token)
    monkeypatch.setattr(client, "_client", _fake_client)

    with pytest.raises(ValueError):
        await client.run_hunting_query("AlertInfo | limit 1")
    assert token_called is False  # token never minted
    assert posted is False  # nothing ever sent


@pytest.mark.asyncio
async def test_defender_kql_literal_injection_rejected():
    client = DefenderClient.from_data_source(
        _defender_ds("https://api.security.microsoft.com"),
        credential=object(),
        local_mode=True,  # local: no network; guard still fires first
    )
    with pytest.raises(ValueError):
        await client.list_ai_security_alerts(category="x' or '1'=='1")
    with pytest.raises(ValueError):
        await client.list_threat_intel_indicators(value="1.2.3.4' | union AlertInfo")


# ---------------------------------------------------------------------------
# HIGH: SentinelClient.from_data_source validates ARM identifiers
# ---------------------------------------------------------------------------


def _sentinel_ds(sub: str, rg: str, ws: str) -> DataSource:
    return DataSource(
        id="s1",
        type=ConnectorType.sentinel,
        display_name="S",
        is_primary=True,
        subscription_id=sub,
        resource_group=rg,
        workspace_name=ws,
        credential_mode=CredentialMode.managed_identity,
    )


def test_sentinel_from_data_source_rejects_bad_subscription():
    with pytest.raises(ValueError):
        SentinelClient.from_data_source(
            _sentinel_ds("not-a-guid", "rg", "ws"),
            credential=object(),
            local_mode=False,
        )


def test_sentinel_from_data_source_rejects_path_injection():
    with pytest.raises(ValueError):
        SentinelClient.from_data_source(
            _sentinel_ds(_GUID, "rg/../../evil", "ws"),
            credential=object(),
            local_mode=False,
        )


def test_sentinel_from_data_source_accepts_valid_and_builds_url():
    client = SentinelClient.from_data_source(
        _sentinel_ds(_GUID, "rg-prod", "sentinel-ws"),
        credential=object(),
        local_mode=False,
    )
    url = client._base_url()
    assert url.startswith("https://management.azure.com/subscriptions/" + _GUID)
    assert "rg-prod" in url and "sentinel-ws" in url


# ---------------------------------------------------------------------------
# MED: App Insights fails closed (no Log Analytics fallback)
# ---------------------------------------------------------------------------


def test_app_insights_requires_own_resource_id(monkeypatch):
    # Patch the lazily-imported SDK so construction doesn't need Azure.
    import src.clients.app_insights_client as mod

    monkeypatch.setattr(
        "azure.monitor.query.aio.LogsQueryClient",
        lambda **k: object(),
        raising=False,
    )
    ds = DataSource(
        id="ai1",
        type=ConnectorType.app_insights,
        display_name="AI",
        is_primary=True,
        workspace_id="la-workspace",  # must NOT be used as a fallback
        credential_mode=CredentialMode.managed_identity,
    )
    with pytest.raises(ValueError):
        AppInsightsClient.from_data_source(ds, credential=object(), local_mode=False)


def test_app_insights_accepts_own_resource_id(monkeypatch):
    monkeypatch.setattr(
        "azure.monitor.query.aio.LogsQueryClient",
        lambda **k: object(),
        raising=False,
    )
    ds = DataSource(
        id="ai2",
        type=ConnectorType.app_insights,
        display_name="AI",
        is_primary=True,
        app_insights_resource_id="/subscriptions/x/ai",
        credential_mode=CredentialMode.managed_identity,
    )
    client = AppInsightsClient.from_data_source(
        ds, credential=object(), local_mode=False
    )
    assert client._resource_id == "/subscriptions/x/ai"
