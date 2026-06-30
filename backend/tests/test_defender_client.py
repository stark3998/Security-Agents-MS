"""Tests for the Defender XDR client LOCAL_MODE fixtures."""

from __future__ import annotations

import pytest

from src.clients.defender_client import DefenderClient
from src.config import Settings


def _local_client() -> DefenderClient:
    return DefenderClient(Settings(LOCAL_MODE=True))


@pytest.mark.asyncio
async def test_local_mode_returns_ai_alerts():
    alerts = await _local_client().list_ai_security_alerts()
    categories = {a["Category"] for a in alerts}
    assert "PromptInjection" in categories
    assert "MaliciousModel" in categories


@pytest.mark.asyncio
async def test_local_mode_filters_by_category():
    alerts = await _local_client().list_ai_security_alerts(category="MaliciousModel")
    assert alerts
    assert all(a["Category"] == "MaliciousModel" for a in alerts)


@pytest.mark.asyncio
async def test_alert_evidence_has_model_hash():
    evidence = await _local_client().get_alert_evidence("ai-alert-002")
    assert any(e.get("SHA256") for e in evidence)


@pytest.mark.asyncio
async def test_alert_id_is_validated():
    with pytest.raises(ValueError):
        await _local_client().get_alert_evidence("bad id; drop")


@pytest.mark.asyncio
async def test_local_mode_returns_active_ti_indicators():
    indicators = await _local_client().list_threat_intel_indicators()
    values = {i["ObservableValue"] for i in indicators}
    assert "203.0.113.42" in values
    assert all(i["IsActive"] for i in indicators)
