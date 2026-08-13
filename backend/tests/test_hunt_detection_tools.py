"""Unit tests for the identity/cloud detection tools (AITD-010 through AITD-017).

All tests run in LOCAL_MODE using the table-aware fixture client — no Azure
connections. Each rule is tested to return a string (Markdown or empty findings).
Rules with fixtures that match the detection criteria are additionally asserted
to contain their rule ID in the output.
"""

from __future__ import annotations

import pytest

from src.clients.defender_client import DefenderClient
from src.clients.log_analytics_client import LogAnalyticsClient
from src.tools.hunt_detection_tools import (
    detect_ai_resource_provisioning_anomaly,
    detect_bulk_export_anomaly,
    detect_model_registry_manipulation,
    detect_oauth_consent_phishing,
    detect_sensitive_prompt_exfil,
    detect_service_principal_anomaly,
    detect_subscription_privilege_escalation,
    detect_token_replay_impossible_travel,
    init_hunt_detection_tools,
)


@pytest.fixture(autouse=True)
def setup_tools(local_settings):
    """Initialise hunt detection tools using the real LOCAL_MODE fixture clients."""
    la = LogAnalyticsClient(local_settings)
    defender = DefenderClient(local_settings)
    init_hunt_detection_tools(la, defender, preview_enabled=True)


# ---------------------------------------------------------------------------
# AITD-010 — Service principal anomaly
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_service_principal_anomaly_returns_string():
    result = await detect_service_principal_anomaly(hours_back=24)
    assert isinstance(result, str)


@pytest.mark.asyncio
async def test_detect_service_principal_anomaly_fires_for_carol():
    """carol@contoso.com adds SP on CognitiveServices — not in approved set → FIRES."""
    result = await detect_service_principal_anomaly(hours_back=24)
    assert "AITD-010" in result
    assert "carol@contoso.com" in result


@pytest.mark.asyncio
async def test_detect_service_principal_anomaly_includes_mitre_tag():
    result = await detect_service_principal_anomaly(hours_back=24)
    assert "T1098.001" in result


# ---------------------------------------------------------------------------
# AITD-011 — OAuth consent phishing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_oauth_consent_phishing_returns_string():
    result = await detect_oauth_consent_phishing(hours_back=24)
    assert isinstance(result, str)


@pytest.mark.asyncio
async def test_detect_oauth_consent_phishing_fires_for_carol():
    """carol@contoso.com consents at 12:58 and accesses AI at 13:06 (8 min) → FIRES."""
    result = await detect_oauth_consent_phishing(hours_back=24)
    assert "AITD-011" in result
    assert "carol@contoso.com" in result


# ---------------------------------------------------------------------------
# AITD-012 — Token replay / impossible travel
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_token_replay_impossible_travel_returns_string():
    result = await detect_token_replay_impossible_travel(hours_back=24)
    assert isinstance(result, str)


@pytest.mark.asyncio
async def test_detect_token_replay_fires_for_carol():
    """carol@contoso.com: NG at 13:03/13:04, RU at 13:05 — impossible travel → FIRES."""
    result = await detect_token_replay_impossible_travel(hours_back=24)
    assert "AITD-012" in result
    assert "carol@contoso.com" in result


@pytest.mark.asyncio
async def test_detect_token_replay_includes_mitre_tag():
    result = await detect_token_replay_impossible_travel(hours_back=24)
    assert "T1550.001" in result


# ---------------------------------------------------------------------------
# AITD-013 — Bulk export anomaly
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_bulk_export_anomaly_returns_string():
    """Fixture callers have < 5 requests; rule returns empty findings (still a str)."""
    result = await detect_bulk_export_anomaly(hours_back=24)
    assert isinstance(result, str)


# ---------------------------------------------------------------------------
# AITD-014 — Sensitive prompt exfiltration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_sensitive_prompt_exfil_returns_string():
    """Fixture prompts contain jailbreak text but no PII patterns; returns empty findings."""
    result = await detect_sensitive_prompt_exfil(hours_back=24)
    assert isinstance(result, str)


# ---------------------------------------------------------------------------
# AITD-015 — AI resource provisioning anomaly
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_ai_resource_provisioning_anomaly_returns_string():
    result = await detect_ai_resource_provisioning_anomaly(hours_back=24)
    assert isinstance(result, str)


@pytest.mark.asyncio
async def test_detect_ai_resource_provisioning_anomaly_fires_for_unknown_admin():
    """unknown-admin@contoso.com provisions CognitiveServices → not in approved set → FIRES."""
    result = await detect_ai_resource_provisioning_anomaly(hours_back=24)
    assert "AITD-015" in result
    assert "unknown-admin@contoso.com" in result


@pytest.mark.asyncio
async def test_detect_ai_resource_provisioning_anomaly_includes_mitre_tag():
    result = await detect_ai_resource_provisioning_anomaly(hours_back=24)
    assert "T1578" in result


# ---------------------------------------------------------------------------
# AITD-016 — Subscription privilege escalation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_subscription_privilege_escalation_returns_string():
    result = await detect_subscription_privilege_escalation(hours_back=24)
    assert isinstance(result, str)


@pytest.mark.asyncio
async def test_detect_subscription_privilege_escalation_fires_for_carol():
    """carol@contoso.com assigns Contributor on rg-ai-prod (contains 'ai') → FIRES."""
    result = await detect_subscription_privilege_escalation(hours_back=24)
    assert "AITD-016" in result
    assert "carol@contoso.com" in result


# ---------------------------------------------------------------------------
# AITD-017 — Model registry manipulation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detect_model_registry_manipulation_returns_string():
    result = await detect_model_registry_manipulation(hours_back=24)
    assert isinstance(result, str)


@pytest.mark.asyncio
async def test_detect_model_registry_manipulation_fires_for_carol():
    """carol@contoso.com uploads llama-uploaded-v2 → not in approved SPs → FIRES."""
    result = await detect_model_registry_manipulation(hours_back=24)
    assert "AITD-017" in result
    assert "carol@contoso.com" in result


@pytest.mark.asyncio
async def test_detect_model_registry_manipulation_includes_supply_chain_tag():
    result = await detect_model_registry_manipulation(hours_back=24)
    assert "T1195" in result or "Supply Chain" in result


# ---------------------------------------------------------------------------
# Catalog tools
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_detection_patterns_covers_all_rules():
    from src.tools.catalog_tools import list_detection_patterns

    result = await list_detection_patterns()
    assert "AITD-001" in result
    assert "AITD-017" in result
    # Spot-check a few rules across tiers
    assert "AITD-009" in result
    assert "AITD-010" in result


@pytest.mark.asyncio
async def test_get_coverage_by_atlas_technique():
    from src.tools.catalog_tools import get_coverage_by_technique

    result = await get_coverage_by_technique("AML.T0051")
    # AML.T0051 is in AITD-001 and AITD-005
    assert "AITD-001" in result or "AITD-005" in result


@pytest.mark.asyncio
async def test_get_coverage_by_attack_technique():
    from src.tools.catalog_tools import get_coverage_by_technique

    result = await get_coverage_by_technique("T1195")
    assert "AITD-017" in result


@pytest.mark.asyncio
async def test_get_coverage_by_owasp_llm():
    from src.tools.catalog_tools import get_coverage_by_technique

    result = await get_coverage_by_technique("LLM01")
    assert "AITD-001" in result or "AITD-002" in result


@pytest.mark.asyncio
async def test_get_coverage_no_match():
    from src.tools.catalog_tools import get_coverage_by_technique

    result = await get_coverage_by_technique("UNKNOWN.T9999")
    assert "No detection rules" in result
