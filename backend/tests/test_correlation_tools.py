"""Unit tests for correlation tools (AITD-004/007/008/009) and the shared schema."""

from __future__ import annotations

import pytest

from src.tools.correlation_tools import (
    correlate_anomalous_source_ip,
    correlate_app_telemetry_defender,
    correlate_compromised_account,
    correlate_threat_intel_ip,
    init_correlation_tools,
    query_threat_intel_indicators_table,
)
from src.tools.formatting import (
    CorrelationFinding,
    _sanitize_literal,
    format_findings,
)


def _kql_calls(mock_client) -> list[str]:
    return [call.args[0] for call in mock_client.query.call_args_list]


def _sample_finding(**overrides) -> CorrelationFinding:
    base = dict(
        rule_id="AITD-001",
        title="Prompt Injection",
        severity="High",
        signals_fused=["AppGenAIContent", "SecurityAlert"],
        entities={"user": "carol@contoso.com", "ip": "203.0.113.42"},
        attempt_count=6,
        threshold=3,
        window="10m",
        mitre_atlas=["AML.T0051"],
        owasp_llm=["LLM01"],
        nist_ai_rmf=["MEASURE 2.6"],
        ir_playbook="Prompt Injection",
        recommended_action="Investigate — REQUIRES HUMAN APPROVAL",
        confidence="High",
    )
    base.update(overrides)
    return CorrelationFinding(**base)


# ---------------------------------------------------------------------------
# Shared schema + formatter
# ---------------------------------------------------------------------------


def test_format_findings_empty():
    assert format_findings([]) == "No correlated findings."


def test_format_findings_summary_headers():
    out = format_findings([_sample_finding()])
    assert "Rule ID" in out and "MITRE ATLAS" in out
    assert "OWASP LLM" in out and "IR Playbook" in out


def test_format_findings_escapes_pipe():
    out = format_findings([_sample_finding(entities={"user": "a|b"})])
    assert r"a\|b" in out


def test_format_findings_degraded_shows_caveat():
    out = format_findings(
        [
            _sample_finding(
                degraded=True,
                confidence="Medium",
                data_caveats=["ASimAgentEventLogs unavailable (not GA)"],
            )
        ]
    )
    assert "Data caveats" in out
    assert "ASimAgentEventLogs" in out


def test_correlation_finding_has_contract_fields():
    f = _sample_finding()
    for field in ("rule_id", "mitre_atlas", "owasp_llm", "nist_ai_rmf", "ir_playbook", "confidence"):
        assert hasattr(f, field)


# ---------------------------------------------------------------------------
# AITD-004 — Anomalous source IP
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_anomalous_source_ip_uses_baseline(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_correlation_tools(mock_table_aware_log_analytics_client, mock_defender_client)
    result = await correlate_anomalous_source_ip(hours_back=1)

    kql = "\n".join(_kql_calls(mock_table_aware_log_analytics_client))
    assert "AzureDiagnostics" in kql
    assert "SigninLogs" in kql
    assert "ago(7d)" in kql  # 7-day baseline window is hardcoded
    assert "AITD-004" in result
    assert "AML.T0024" in result


@pytest.mark.asyncio
async def test_anomalous_source_ip_validates_user(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_correlation_tools(mock_table_aware_log_analytics_client, mock_defender_client)
    with pytest.raises(ValueError):
        await correlate_anomalous_source_ip(user_upn="a' | union X")


# ---------------------------------------------------------------------------
# AITD-007 — Compromised account
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_compromised_account_inner_joins_user(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_correlation_tools(mock_table_aware_log_analytics_client, mock_defender_client)
    result = await correlate_compromised_account(hours_back=24)

    kql = "\n".join(_kql_calls(mock_table_aware_log_analytics_client))
    assert "AzureDiagnostics" in kql
    assert "SigninLogs" in kql
    assert "AITD-007" in result
    assert "LLM06" in result
    assert "carol@contoso.com" in result  # the compromised user from fixtures


# ---------------------------------------------------------------------------
# AITD-008 — App telemetry x Defender
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_app_telemetry_defender_correlation(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_correlation_tools(mock_table_aware_log_analytics_client, mock_defender_client)
    result = await correlate_app_telemetry_defender(hours_back=24)

    mock_defender_client.list_ai_security_alerts.assert_awaited()
    assert "AITD-008" in result
    assert "secops-genai-agent" in result


# ---------------------------------------------------------------------------
# AITD-009 — Threat intel IP correlation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_threat_intel_ip_match(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_correlation_tools(mock_table_aware_log_analytics_client, mock_defender_client)
    result = await correlate_threat_intel_ip(hours_back=24)

    mock_defender_client.list_threat_intel_indicators.assert_awaited()
    assert "AITD-009" in result
    assert "AML.T0024" in result
    assert "203.0.113.42" in result  # TI-confirmed attacker IP


# ---------------------------------------------------------------------------
# TI-table reader (ThreatIntel agent)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ti_indicators_table_reader(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_correlation_tools(mock_table_aware_log_analytics_client, mock_defender_client)
    result = await query_threat_intel_indicators_table(indicator_type="ipv4-addr")
    kql = _kql_calls(mock_table_aware_log_analytics_client)[0]
    assert "ThreatIntelIndicators" in kql
    assert "203.0.113.42" in result


# ---------------------------------------------------------------------------
# Sanitiser unit tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,kind",
    [
        ("evil' or '1'='1", "upn"),
        ("1.2.3.4; drop", "ip"),
        ("not-an-ip", "ip"),
        ("xyz | union", "generic"),
    ],
)
def test_sanitize_literal_rejects(value, kind):
    with pytest.raises(ValueError):
        _sanitize_literal(value, kind)


def test_sanitize_literal_accepts_valid():
    assert _sanitize_literal("carol@contoso.com", "upn") == "carol@contoso.com"
    assert _sanitize_literal("203.0.113.42", "ip") == "203.0.113.42"
