"""Tests for HuntRunner and the POST /api/hunt/start SSE endpoint.

All tests run in LOCAL_MODE — no Azure connections required. Detection and
correlation tools are initialised with the real LOCAL_MODE fixture clients so
TOOL_REGISTRY entries resolve to working functions.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import pytest

from src.clients.defender_client import DefenderClient
from src.clients.log_analytics_client import LogAnalyticsClient
from src.services.hunt_runner import HuntRunner
from src.tools.ai_runtime_tools import init_ai_runtime_tools
from src.tools.correlation_tools import init_correlation_tools
from src.tools.hunt_detection_tools import init_hunt_detection_tools
from src.tools.hunt_tools import init_hunt_tools

# ---------------------------------------------------------------------------
# Canned responses used in patched tests
# ---------------------------------------------------------------------------

_HYP_WITH_REGISTRY_TOOL = json.dumps(
    {
        "hypothesis": "test hypothesis",
        "signals_to_query": ["detect_service_principal_anomaly"],
        "rationale": "test rationale",
    }
)

_EVAL_CONFIRMED_NO_PIVOT = json.dumps(
    {
        "verdict": "confirmed",
        "confidence": "High",
        "pivot_to": "",
        "summary": "confirmed with high confidence",
    }
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def setup_all_tools(local_settings):
    """Initialise every tool module in LOCAL_MODE before each test.

    Uses the real LogAnalyticsClient / DefenderClient constructors which
    short-circuit to fixtures when LOCAL_MODE is True — no Azure calls.
    """
    init_hunt_tools(foundry_client=None, local_mode=True)
    la = LogAnalyticsClient(local_settings)
    defender = DefenderClient(local_settings)
    init_hunt_detection_tools(la, defender, preview_enabled=True)
    init_correlation_tools(la, defender, preview_enabled=True)
    init_ai_runtime_tools(la, defender, preview_enabled=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _collect(objective: str) -> list[dict]:
    """Run HuntRunner.run and collect all events into a list."""
    events: list[dict] = []
    async for event in HuntRunner().run(objective):
        events.append(event)
    return events


# ---------------------------------------------------------------------------
# HuntRunner unit tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hunt_runner_emits_hunt_start():
    """First emitted event is hunt_start with session_id and objective."""
    events = await _collect("detect AI credential abuse")
    assert events[0]["type"] == "hunt_start"
    assert events[0]["session_id"]  # non-empty UUID string
    assert events[0]["objective"] == "detect AI credential abuse"
    assert events[0]["timestamp"]  # ISO timestamp present


@pytest.mark.asyncio
async def test_hunt_runner_emits_hypothesis_generated():
    """Second event is hypothesis_generated with iteration=1."""
    events = await _collect("find lateral movement")
    hyp_events = [e for e in events if e["type"] == "hypothesis_generated"]
    assert len(hyp_events) >= 1
    first = hyp_events[0]
    assert first["iteration"] == 1
    assert first["hypothesis"]
    assert isinstance(first["signals_to_query"], list)
    assert first["rationale"]


@pytest.mark.asyncio
async def test_hunt_runner_emits_tool_called_and_result():
    """tool_called and tool_result events appear for each registry tool signal."""
    with (
        patch(
            "src.services.hunt_runner.generate_hypothesis",
            AsyncMock(return_value=_HYP_WITH_REGISTRY_TOOL),
        ),
        patch(
            "src.services.hunt_runner.evaluate_hypothesis",
            AsyncMock(return_value=_EVAL_CONFIRMED_NO_PIVOT),
        ),
    ):
        events = await _collect("test objective")

    tool_called = [e for e in events if e["type"] == "tool_called"]
    tool_result = [e for e in events if e["type"] == "tool_result"]

    assert len(tool_called) == 1
    assert tool_called[0]["tool"] == "detect_service_principal_anomaly"
    assert tool_called[0]["iteration"] == 1

    assert len(tool_result) == 1
    assert tool_result[0]["tool"] == "detect_service_principal_anomaly"
    assert isinstance(tool_result[0]["finding_count"], int)
    assert tool_result[0]["severity"]  # non-empty string
    assert isinstance(tool_result[0]["summary"], str)


@pytest.mark.asyncio
async def test_hunt_runner_emits_hunt_concluded():
    """Last emitted event is hunt_concluded with report_markdown."""
    events = await _collect("find exfiltration")
    assert events[-1]["type"] == "hunt_concluded"
    last = events[-1]
    assert isinstance(last["total_iterations"], int)
    assert last["total_iterations"] >= 1
    assert isinstance(last["findings_count"], int)
    assert isinstance(last["ioc_count"], int)
    assert last["report_markdown"]  # non-empty Markdown report


@pytest.mark.asyncio
async def test_hunt_runner_full_sequence_ordering():
    """Events appear in the correct order across a single iteration with tool calls."""
    with (
        patch(
            "src.services.hunt_runner.generate_hypothesis",
            AsyncMock(return_value=_HYP_WITH_REGISTRY_TOOL),
        ),
        patch(
            "src.services.hunt_runner.evaluate_hypothesis",
            AsyncMock(return_value=_EVAL_CONFIRMED_NO_PIVOT),
        ),
    ):
        events = await _collect("find exfiltration")

    types = [e["type"] for e in events]

    # Required event types present
    assert "hunt_start" in types
    assert "hypothesis_generated" in types
    assert "tool_called" in types
    assert "tool_result" in types
    assert "hypothesis_evaluated" in types
    assert "hunt_concluded" in types

    # Relative ordering within first iteration
    idx = {t: types.index(t) for t in types if t in {
        "hunt_start",
        "hypothesis_generated",
        "tool_called",
        "tool_result",
        "hypothesis_evaluated",
        "hunt_concluded",
    }}
    assert idx["hunt_start"] < idx["hypothesis_generated"]
    assert idx["hypothesis_generated"] < idx["tool_called"]
    assert idx["tool_called"] < idx["tool_result"]
    assert idx["tool_result"] < idx["hypothesis_evaluated"]
    assert idx["hypothesis_evaluated"] < idx["hunt_concluded"]


# ---------------------------------------------------------------------------
# Endpoint tests
# ---------------------------------------------------------------------------


def test_start_hunt_endpoint_returns_200(local_app_client):
    """POST /api/hunt/start returns 200 with text/event-stream content type."""
    resp = local_app_client.post(
        "/api/hunt/start", json={"objective": "test objective"}
    )
    assert resp.status_code == 200
    assert "text/event-stream" in resp.headers["content-type"]


def test_hunt_stream_emits_error_event_on_runner_failure(local_app_client):
    """SSE endpoint emits a final error event when HuntRunner.run raises."""

    async def _error_gen(objective: str):  # noqa: RUF029
        raise RuntimeError("runner boom")
        yield  # pragma: no cover — keeps this an async generator

    with patch.object(HuntRunner, "run", lambda self, obj: _error_gen(obj)):
        resp = local_app_client.post(
            "/api/hunt/start", json={"objective": "test"}
        )

    assert resp.status_code == 200  # SSE stays 200; error is in the stream

    events: list[dict] = []
    for chunk in resp.text.split("\n\n"):
        chunk = chunk.strip()
        if chunk.startswith("data: "):
            events.append(json.loads(chunk[len("data: "):]))

    error_events = [e for e in events if e.get("type") == "error"]
    assert len(error_events) == 1, f"Expected 1 error event, got: {events}"
    assert "runner boom" in error_events[0]["message"]


@pytest.mark.asyncio
async def test_tool_error_event_emitted():
    """A tool_error event is yielded when a tool callable raises."""
    from src.services.hunt_runner import TOOL_REGISTRY

    failing_tool = AsyncMock(side_effect=RuntimeError("tool boom"))

    with (
        patch(
            "src.services.hunt_runner.generate_hypothesis",
            AsyncMock(return_value=_HYP_WITH_REGISTRY_TOOL),
        ),
        patch(
            "src.services.hunt_runner.evaluate_hypothesis",
            AsyncMock(return_value=_EVAL_CONFIRMED_NO_PIVOT),
        ),
        patch(
            "src.services.hunt_runner.conclude_hunt",
            AsyncMock(return_value="## Report"),
        ),
        patch.dict(
            TOOL_REGISTRY,
            {"detect_service_principal_anomaly": failing_tool},
        ),
    ):
        events = await _collect("test objective")

    tool_error_events = [e for e in events if e.get("type") == "tool_error"]
    assert len(tool_error_events) == 1, f"Expected 1 tool_error event, got: {events}"
    assert tool_error_events[0]["tool"] == "detect_service_principal_anomaly"
    assert "tool boom" in tool_error_events[0]["message"]
    assert tool_error_events[0]["iteration"] == 1


def test_start_hunt_endpoint_streams_json_events(local_app_client):
    """Each SSE data line is valid JSON with a ``type`` field."""
    resp = local_app_client.post(
        "/api/hunt/start", json={"objective": "test hunt"}
    )
    assert resp.status_code == 200

    events: list[dict] = []
    for chunk in resp.text.split("\n\n"):
        chunk = chunk.strip()
        if chunk.startswith("data: "):
            payload = json.loads(chunk[len("data: "):])
            events.append(payload)

    assert len(events) >= 2, "Expected at least hunt_start and hunt_concluded"
    for event in events:
        assert "type" in event, f"Event missing 'type': {event}"

    types = [e["type"] for e in events]
    assert types[0] == "hunt_start"
    assert types[-1] == "hunt_concluded"
