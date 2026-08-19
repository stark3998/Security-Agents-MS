"""Unit tests for the hypothesis-driven hunt loop tools (hunt_tools.py).

All tests run in LOCAL_MODE with foundry_client=None — no Azure connections.
"""

from __future__ import annotations

import json

import pytest

from src.agents.registry import load_prompt
from src.tools.hunt_tools import (
    conclude_hunt,
    evaluate_hypothesis,
    generate_hypothesis,
    init_hunt_tools,
)


@pytest.fixture(autouse=True)
def setup_tools():
    """Initialise hunt tools in LOCAL_MODE for every test."""
    init_hunt_tools(foundry_client=None, local_mode=True)


# ---------------------------------------------------------------------------
# generate_hypothesis
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_generate_hypothesis_returns_valid_json():
    result = await generate_hypothesis("find signs of credential abuse", "[]")
    data = json.loads(result)
    assert "hypothesis" in data
    assert "signals_to_query" in data
    assert "rationale" in data
    assert isinstance(data["signals_to_query"], list)
    assert len(data["signals_to_query"]) > 0


@pytest.mark.asyncio
async def test_generate_hypothesis_with_prior_history():
    history = json.dumps([{"text": "previous hypothesis", "verdict": "denied"}])
    result = await generate_hypothesis("find AI credential abuse", history)
    data = json.loads(result)
    assert "hypothesis" in data


@pytest.mark.asyncio
async def test_generate_hypothesis_signals_are_tool_names():
    """signals_to_query must contain tool function names (not KQL table names)
    so HuntRunner can dispatch them via TOOL_REGISTRY."""
    from src.services.hunt_runner import TOOL_REGISTRY

    result = await generate_hypothesis("test objective")
    data = json.loads(result)
    for signal in data["signals_to_query"]:
        assert signal in TOOL_REGISTRY, (
            f"Signal {signal!r} is not a registered tool name. "
            "signals_to_query must use TOOL_REGISTRY keys."
        )


# ---------------------------------------------------------------------------
# evaluate_hypothesis
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_evaluate_hypothesis_returns_valid_json():
    result = await evaluate_hypothesis("test hypothesis", "no evidence table")
    data = json.loads(result)
    assert data["verdict"] in ("confirmed", "denied", "partial", "insufficient")
    assert data["confidence"] in ("High", "Medium", "Low")
    assert "pivot_to" in data
    assert "summary" in data


@pytest.mark.asyncio
async def test_evaluate_hypothesis_confirmed_has_pivot():
    result = await evaluate_hypothesis(
        "attacker is abusing credentials",
        "| user | ip |\n| carol@contoso.com | 203.0.113.42 |",
    )
    data = json.loads(result)
    # LOCAL_MODE always returns "confirmed" with High confidence
    assert data["verdict"] == "confirmed"
    assert data["confidence"] == "High"


# ---------------------------------------------------------------------------
# conclude_hunt
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_conclude_hunt_returns_markdown_report():
    from src.models.hunt import HuntSession, HypothesisRecord

    session = HuntSession(objective="find threats")
    session.hypotheses.append(
        HypothesisRecord(text="hypothesis 1", verdict="confirmed", confidence="High")
    )
    result = await conclude_hunt(session.to_json())
    assert isinstance(result, str)
    assert len(result) > 0
    # Must contain key report sections
    assert "Hunt Report" in result or "Executive Summary" in result


@pytest.mark.asyncio
async def test_conclude_hunt_includes_objective():
    from src.models.hunt import HuntSession

    session = HuntSession(objective="detect AI credential abuse campaign")
    result = await conclude_hunt(session.to_json())
    assert "detect AI credential abuse campaign" in result


@pytest.mark.asyncio
async def test_conclude_hunt_includes_requires_human_approval():
    from src.models.hunt import HuntSession

    session = HuntSession(objective="test hunt")
    result = await conclude_hunt(session.to_json())
    assert "REQUIRES HUMAN APPROVAL" in result or "HUMAN APPROVAL" in result


@pytest.mark.asyncio
async def test_conclude_hunt_invalid_json_does_not_crash():
    result = await conclude_hunt("not-valid-json")
    assert isinstance(result, str)
    assert len(result) > 0


# ---------------------------------------------------------------------------
# Hunt model
# ---------------------------------------------------------------------------


def test_hunt_session_round_trips():
    from src.models.hunt import HuntSession, HypothesisRecord

    session = HuntSession(objective="find threats")
    session.hypotheses.append(
        HypothesisRecord(
            text="hypothesis 1",
            signals_tried=["SigninLogs"],
            verdict="confirmed",
            confidence="High",
            pivot_to="next hypothesis",
        )
    )
    session.iocs_discovered.append({"type": "ip", "value": "203.0.113.42"})
    session.concluded = True
    session.conclusion = "Campaign confirmed"

    recovered = HuntSession.from_dict(session.to_dict())
    assert recovered.objective == session.objective
    assert len(recovered.hypotheses) == 1
    assert recovered.hypotheses[0].verdict == "confirmed"
    assert recovered.iocs_discovered[0]["value"] == "203.0.113.42"
    assert recovered.concluded is True


def test_hunt_session_to_json_is_parseable():
    from src.models.hunt import HuntSession

    session = HuntSession(objective="test")
    json_str = session.to_json()
    parsed = json.loads(json_str)
    assert parsed["objective"] == "test"


# ---------------------------------------------------------------------------
# Prompt file
# ---------------------------------------------------------------------------


def test_hunt_prompt_file_loads():
    """Verify the hunt.md prompt file can be loaded."""
    content = load_prompt("hunt")
    assert content.strip()
    assert "Hunt Loop" in content
    assert "generate_hypothesis" in content
    assert "evaluate_hypothesis" in content
    assert "conclude_hunt" in content
    assert "REQUIRES HUMAN APPROVAL" in content
