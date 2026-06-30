"""Tests for the table-aware LOCAL_MODE LogAnalyticsClient."""

from __future__ import annotations

from datetime import timedelta

import pytest

from src.clients.log_analytics_client import LogAnalyticsClient, _FIXTURE_ROWS
from src.config import Settings


def _client(preview: bool = True) -> LogAnalyticsClient:
    return LogAnalyticsClient(
        Settings(LOCAL_MODE=True, AI_RUNTIME_PREVIEW_TABLES_ENABLED=preview)
    )


@pytest.mark.parametrize(
    "table,column",
    [
        ("AppGenAIContent", "PromptHash"),
        ("AzureDiagnostics", "CallerIPAddress"),
        ("ApiManagementGatewayLogs", "ApiId"),
        ("AppTraces", "Message"),
        ("ThreatIntelIndicators", "ObservableValue"),
        ("SigninLogs", "UserPrincipalName"),
    ],
)
@pytest.mark.asyncio
async def test_query_returns_table_specific_fixture(table, column):
    rows = await _client().query(f"{table}\n| where TimeGenerated > ago(1h)", timedelta(hours=1))
    assert rows, f"{table} returned no fixture rows"
    assert any(column in r for r in rows), f"{table} fixture missing column {column}"


@pytest.mark.asyncio
async def test_unknown_table_falls_back_to_default_rows():
    rows = await _client().query("SomeUnknownTable\n| take 1", timedelta(hours=1))
    assert rows == _FIXTURE_ROWS


@pytest.mark.asyncio
async def test_signin_logs_back_compat():
    rows = await _client().query("SigninLogs\n| where x == 1", timedelta(hours=1))
    assert any(r.get("UserPrincipalName") == "alice@contoso.com" for r in rows)


@pytest.mark.asyncio
async def test_preview_table_available_when_flag_on():
    assert await _client(preview=True).table_exists("AADAgentRiskEvents") is True
    rows = await _client(preview=True).query(
        "ASimAgentEventLogs\n| take 5", timedelta(hours=1)
    )
    assert rows


@pytest.mark.asyncio
async def test_preview_table_absent_when_flag_off():
    client = _client(preview=False)
    assert await client.table_exists("AADAgentRiskEvents") is False
    rows = await client.query("ASimAgentEventLogs\n| take 5", timedelta(hours=1))
    assert rows == []
