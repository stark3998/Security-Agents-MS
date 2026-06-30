"""Unit tests for tool functions in src/tools/."""

from __future__ import annotations

import pytest
import pytest_asyncio
from unittest.mock import AsyncMock


# ---------------------------------------------------------------------------
# KQL guard tests
# ---------------------------------------------------------------------------


def test_guard_kql_allows_safe_clause():
    from src.tools.log_analytics_tools import _guard_kql
    # Should not raise for a safe WHERE clause
    _guard_kql("UserPrincipalName == 'alice@contoso.com'")
    _guard_kql("ResultType != 0 and IPAddress == '1.2.3.4'")
    _guard_kql("")  # empty is fine


@pytest.mark.parametrize("evil", [
    "union * | summarize",
    "| externaldata(col:string) ['https://evil.com']",
    "materialize(SecurityAlert)",
    "UNION SigninLogs",  # case-insensitive
])
def test_guard_kql_blocks_dangerous_patterns(evil: str):
    from src.tools.log_analytics_tools import _guard_kql
    with pytest.raises(ValueError, match="blocked operator"):
        _guard_kql(evil)


# ---------------------------------------------------------------------------
# _rows_to_markdown helper
# ---------------------------------------------------------------------------


def test_rows_to_markdown_empty():
    from src.tools.log_analytics_tools import _rows_to_markdown
    assert _rows_to_markdown([]) == "No results found."


def test_rows_to_markdown_single_row():
    from src.tools.log_analytics_tools import _rows_to_markdown
    rows = [{"User": "alice", "IP": "1.2.3.4", "Result": "Success"}]
    table = _rows_to_markdown(rows)
    assert "| User | IP | Result |" in table
    assert "| alice | 1.2.3.4 | Success |" in table
    assert "---" in table


def test_rows_to_markdown_escapes_pipe_in_cell():
    from src.tools.log_analytics_tools import _rows_to_markdown
    rows = [{"Description": "a | b"}]
    table = _rows_to_markdown(rows)
    # Pipe inside cell value must be escaped
    assert r"a \| b" in table


# ---------------------------------------------------------------------------
# safe_query_signin_logs
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_safe_query_signin_logs_calls_client(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, safe_query_signin_logs
    init_log_analytics_tools(mock_log_analytics_client)

    result = await safe_query_signin_logs(where_clause="", hours_back=24)

    mock_log_analytics_client.query.assert_awaited_once()
    call_args = mock_log_analytics_client.query.call_args
    kql: str = call_args[0][0]
    assert "SigninLogs" in kql
    assert "ago(24h)" in kql


@pytest.mark.asyncio
async def test_safe_query_signin_logs_injects_where_clause(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, safe_query_signin_logs
    init_log_analytics_tools(mock_log_analytics_client)

    await safe_query_signin_logs(where_clause="UserPrincipalName == 'bob@test.com'")

    kql: str = mock_log_analytics_client.query.call_args[0][0]
    assert "UserPrincipalName == 'bob@test.com'" in kql


@pytest.mark.asyncio
async def test_safe_query_signin_logs_caps_hours_back(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, safe_query_signin_logs
    init_log_analytics_tools(mock_log_analytics_client)

    # Requesting more than 168 hours should be capped
    await safe_query_signin_logs(hours_back=9999)
    kql: str = mock_log_analytics_client.query.call_args[0][0]
    assert "ago(168h)" in kql


@pytest.mark.asyncio
async def test_safe_query_signin_logs_rejects_injection(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, safe_query_signin_logs
    init_log_analytics_tools(mock_log_analytics_client)

    with pytest.raises(ValueError):
        await safe_query_signin_logs(where_clause="x | union SecurityAlert")


@pytest.mark.asyncio
async def test_safe_query_signin_logs_empty_returns_no_results(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, safe_query_signin_logs
    mock_log_analytics_client.query = AsyncMock(return_value=[])
    init_log_analytics_tools(mock_log_analytics_client)

    result = await safe_query_signin_logs()
    assert result == "No results found."


# ---------------------------------------------------------------------------
# query_security_alerts
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_query_security_alerts_with_severity(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, query_security_alerts
    mock_log_analytics_client.query = AsyncMock(return_value=[])
    init_log_analytics_tools(mock_log_analytics_client)

    await query_security_alerts(severity="High")
    kql: str = mock_log_analytics_client.query.call_args[0][0]
    assert '"High"' in kql
    assert "SecurityAlert" in kql


@pytest.mark.asyncio
async def test_query_security_alerts_no_severity(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, query_security_alerts
    mock_log_analytics_client.query = AsyncMock(return_value=[])
    init_log_analytics_tools(mock_log_analytics_client)

    await query_security_alerts(severity=None)
    kql: str = mock_log_analytics_client.query.call_args[0][0]
    # No severity WHERE filter applied (AlertSeverity still appears in the project clause).
    assert "where AlertSeverity" not in kql


# ---------------------------------------------------------------------------
# query_mfa_events
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_query_mfa_events_contains_mfa_filter(mock_log_analytics_client):
    from src.tools.log_analytics_tools import init_log_analytics_tools, query_mfa_events
    mock_log_analytics_client.query = AsyncMock(return_value=[])
    init_log_analytics_tools(mock_log_analytics_client)

    await query_mfa_events(hours_back=48)
    kql: str = mock_log_analytics_client.query.call_args[0][0]
    assert "singleFactorAuthentication" in kql
    assert "ago(48h)" in kql
