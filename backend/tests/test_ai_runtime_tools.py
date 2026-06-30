"""Unit tests for the AI-runtime detection tools (rules AITD-001/002/003/005/006)."""

from __future__ import annotations

import pytest

from src.tools.ai_runtime_tools import (
    detect_content_safety_burst,
    detect_coordinated_prompt_attack,
    detect_malicious_ai_model,
    detect_prompt_injection,
    detect_rate_limit_cost_abuse,
    init_ai_runtime_tools,
    query_azure_diagnostics,
    query_genai_content,
)


def _kql_calls(mock_client) -> list[str]:
    """Return every KQL string passed to the mock client's query()."""
    return [call.args[0] for call in mock_client.query.call_args_list]


# ---------------------------------------------------------------------------
# AITD-001 — Prompt injection / jailbreak
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_prompt_injection_fuses_three_sources(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_ai_runtime_tools(
        mock_table_aware_log_analytics_client, mock_defender_client, preview_enabled=True
    )
    result = await detect_prompt_injection(hours_back=1)

    kql = "\n".join(_kql_calls(mock_table_aware_log_analytics_client))
    assert "AppGenAIContent" in kql
    assert "ASimAgentEventLogs" in kql
    assert "AITD-001" in result
    assert "AML.T0051" in result and "AML.T0054" in result
    assert "LLM01" in result
    assert "Prompt Injection" in result


@pytest.mark.asyncio
async def test_prompt_injection_degrades_without_preview(
    mock_log_analytics_client_no_preview, mock_defender_client
):
    init_ai_runtime_tools(
        mock_log_analytics_client_no_preview, mock_defender_client, preview_enabled=False
    )
    result = await detect_prompt_injection(hours_back=1)

    # Still fires from GA arms (AppGenAIContent + Defender alert)…
    assert "AITD-001" in result
    # …but flags the skipped preview table and lowers confidence.
    assert "ASimAgentEventLogs" in result
    assert "Medium" in result


# ---------------------------------------------------------------------------
# AITD-002 — Content safety burst
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_content_safety_burst_tags_owasp(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_ai_runtime_tools(
        mock_table_aware_log_analytics_client, mock_defender_client, preview_enabled=True
    )
    result = await detect_content_safety_burst(hours_back=1)

    kql = "\n".join(_kql_calls(mock_table_aware_log_analytics_client))
    assert "AzureDiagnostics" in kql
    assert "AppGenAIContent" in kql
    assert "AITD-002" in result
    assert "LLM01" in result and "LLM02" in result
    assert "Data Leakage" in result


# ---------------------------------------------------------------------------
# AITD-003 — Rate-limit / cost abuse
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rate_limit_abuse_counts_per_caller(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_ai_runtime_tools(
        mock_table_aware_log_analytics_client, mock_defender_client, preview_enabled=True
    )
    result = await detect_rate_limit_cost_abuse(hours_back=1)

    kql = "\n".join(_kql_calls(mock_table_aware_log_analytics_client))
    assert "AzureDiagnostics" in kql
    assert "ApiManagementGatewayLogs" in kql
    assert "429" in kql
    assert "AITD-003" in result
    assert "AML.T0034" in result
    assert "45.155.205.233" in result  # the abusing caller from fixtures


# ---------------------------------------------------------------------------
# AITD-005 — Coordinated prompt attack
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_coordinated_prompt_attack_groups_by_hash(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_ai_runtime_tools(
        mock_table_aware_log_analytics_client, mock_defender_client, preview_enabled=True
    )
    result = await detect_coordinated_prompt_attack(hours_back=1)

    kql = "\n".join(_kql_calls(mock_table_aware_log_analytics_client))
    assert "AppGenAIContent" in kql
    assert "PromptHash" in kql
    assert "AITD-005" in result
    assert "AML.T0051" in result


# ---------------------------------------------------------------------------
# AITD-006 — Malicious AI model
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_malicious_model_uses_defender_evidence(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_ai_runtime_tools(
        mock_table_aware_log_analytics_client, mock_defender_client, preview_enabled=True
    )
    result = await detect_malicious_ai_model(hours_back=1)

    mock_defender_client.list_ai_security_alerts.assert_awaited()
    mock_defender_client.get_alert_evidence.assert_awaited()
    assert "AITD-006" in result
    assert "AML.T0010" in result and "AML.T0020" in result
    assert "llama-uploaded-v2" in result


# ---------------------------------------------------------------------------
# Cross-cutting: caps, empties, sanitisation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_query_genai_content_sanitizes_flag(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_ai_runtime_tools(
        mock_table_aware_log_analytics_client, mock_defender_client, preview_enabled=True
    )
    with pytest.raises(ValueError):
        await query_genai_content(content_flag="a' | union X")


@pytest.mark.asyncio
async def test_query_azure_diagnostics_caps_hours_back(
    mock_table_aware_log_analytics_client, mock_defender_client
):
    init_ai_runtime_tools(
        mock_table_aware_log_analytics_client, mock_defender_client, preview_enabled=True
    )
    await query_azure_diagnostics(hours_back=9999)
    kql = _kql_calls(mock_table_aware_log_analytics_client)[0]
    assert "ago(168h)" in kql
