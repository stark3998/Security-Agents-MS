"""Tests for per-project client resolution via the request-scoped ContextVar.

Proves:
- with a bundle set, the tool resolvers use the bundle's clients;
- with no bundle set, they fall back to the module globals (unchanged behaviour);
- a bundle set in the request context propagates *into* ``asyncio.to_thread``
  workers (the streaming path relies on this).
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from src.clients.bundle import ProjectClientBundle
from src.clients.context import current_bundle, reset_bundle, set_bundle


@pytest.fixture(autouse=True)
def _clear_context():
    """Ensure each test starts and ends with no active bundle."""
    token = set_bundle(None)
    yield
    reset_bundle(token)


def _bundle_with_la(la_client) -> ProjectClientBundle:
    return ProjectClientBundle(log_analytics=la_client)


# ---------------------------------------------------------------------------
# log_analytics_tools resolver
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tool_uses_bundle_when_set():
    import src.tools.log_analytics_tools as la_tools

    default_client = AsyncMock()
    default_client.query = AsyncMock(return_value=[])
    la_tools.init_log_analytics_tools(default_client)

    bundle_client = AsyncMock()
    bundle_client.query = AsyncMock(return_value=[])

    token = set_bundle(_bundle_with_la(bundle_client))
    try:
        await la_tools.safe_query_signin_logs(hours_back=24)
    finally:
        reset_bundle(token)

    bundle_client.query.assert_awaited_once()
    default_client.query.assert_not_awaited()


@pytest.mark.asyncio
async def test_tool_uses_default_when_no_bundle():
    import src.tools.log_analytics_tools as la_tools

    default_client = AsyncMock()
    default_client.query = AsyncMock(return_value=[])
    la_tools.init_log_analytics_tools(default_client)

    await la_tools.safe_query_signin_logs(hours_back=24)

    default_client.query.assert_awaited_once()
    # The captured KQL is still accessible exactly as the existing tests expect.
    kql = default_client.query.call_args[0][0]
    assert "SigninLogs" in kql


@pytest.mark.asyncio
async def test_defender_resolver_prefers_bundle():
    import src.tools.ai_runtime_tools as ai_tools

    default_defender = AsyncMock()
    default_la = AsyncMock()
    default_la.query = AsyncMock(return_value=[])
    ai_tools.init_ai_runtime_tools(default_la, default_defender, preview_enabled=True)

    bundle_defender = AsyncMock()
    bundle_defender.list_ai_security_alerts = AsyncMock(return_value=[])
    bundle_la = AsyncMock()
    bundle_la.query = AsyncMock(return_value=[])
    bundle_la.table_exists = AsyncMock(return_value=False)

    bundle = ProjectClientBundle(
        log_analytics=bundle_la, defender=bundle_defender, preview_enabled=True
    )
    token = set_bundle(bundle)
    try:
        await ai_tools.detect_prompt_injection(hours_back=1)
    finally:
        reset_bundle(token)

    bundle_defender.list_ai_security_alerts.assert_awaited()
    default_defender.list_ai_security_alerts.assert_not_awaited()


# ---------------------------------------------------------------------------
# ContextVar propagation across asyncio.to_thread (the streaming path)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_bundle_propagates_into_to_thread():
    """The streaming path snapshots the context into ``asyncio.to_thread``; a
    bundle set in the request context must be visible inside the worker."""
    import asyncio

    la_client = AsyncMock()
    bundle = _bundle_with_la(la_client)

    token = set_bundle(bundle)
    try:
        seen = await asyncio.to_thread(current_bundle)
    finally:
        reset_bundle(token)

    assert seen is bundle


@pytest.mark.asyncio
async def test_no_bundle_propagates_as_none_into_to_thread():
    import asyncio

    seen = await asyncio.to_thread(current_bundle)
    assert seen is None
