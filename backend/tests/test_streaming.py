"""Streaming tests: SSE event bridge translation and fixture stream."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# AppSSEEvent translation
# ---------------------------------------------------------------------------


def _make_tool_call_step(tool_name: str):
    """Build a minimal fake AgentStreamEvent run-step object for tool calls."""
    tc = SimpleNamespace(
        function=SimpleNamespace(name=tool_name, output=None)
    )
    step = SimpleNamespace(
        step_details=SimpleNamespace(tool_calls=[tc])
    )
    return step


def _make_message_delta(text: str):
    chunk = SimpleNamespace(
        delta=SimpleNamespace(
            content=[
                SimpleNamespace(text=SimpleNamespace(value=text))
            ]
        )
    )
    return chunk


def _make_completed_message(text: str):
    msg = SimpleNamespace(
        content=[
            SimpleNamespace(text=SimpleNamespace(value=text))
        ]
    )
    return msg


class FakeAgentStreamEvent:
    """Minimal stand-in for AgentStreamEvent without the SDK installed."""

    THREAD_RUN_STEP_CREATED = "THREAD_RUN_STEP_CREATED"
    THREAD_RUN_STEP_COMPLETED = "THREAD_RUN_STEP_COMPLETED"
    THREAD_MESSAGE_DELTA = "THREAD_MESSAGE_DELTA"
    THREAD_MESSAGE_COMPLETED = "THREAD_MESSAGE_COMPLETED"


@pytest.fixture(autouse=True)
def patch_agent_stream_event(monkeypatch):
    """Replace the real SDK AgentStreamEvent with the fake so tests run without azure-ai-agents."""
    monkeypatch.setattr(
        "src.streaming.event_bridge.AgentStreamEvent",
        FakeAgentStreamEvent,
        raising=False,
    )


def test_translate_tool_call_step():
    from src.streaming.event_bridge import translate, AppSSEEvent
    step = _make_tool_call_step("safe_query_signin_logs")

    with __import__("unittest.mock", fromlist=["patch"]).patch(
        "src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent
    ):
        result = translate(FakeAgentStreamEvent.THREAD_RUN_STEP_CREATED, step)

    assert result is not None
    assert result.type == "tool_call"
    assert result.payload["tool"] == "safe_query_signin_logs"


def test_translate_agent_routing_step():
    """A tool whose name contains 'agent' should produce an agent_transfer event."""
    from src.streaming.event_bridge import translate

    step = _make_tool_call_step("call_triage_agent")

    with __import__("unittest.mock", fromlist=["patch"]).patch(
        "src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent
    ):
        result = translate(FakeAgentStreamEvent.THREAD_RUN_STEP_CREATED, step)

    assert result is not None
    assert result.type == "agent_transfer"
    assert result.payload["to"] == "TriageAgent"
    assert result.payload["from"] == "OrchestratorAgent"


def test_translate_completed_step_produces_tool_result():
    from src.streaming.event_bridge import translate

    tc = SimpleNamespace(
        function=SimpleNamespace(name="get_risky_users_summary", output="2 risky users found")
    )
    step = SimpleNamespace(step_details=SimpleNamespace(tool_calls=[tc]))

    with __import__("unittest.mock", fromlist=["patch"]).patch(
        "src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent
    ):
        result = translate(FakeAgentStreamEvent.THREAD_RUN_STEP_COMPLETED, step)

    assert result is not None
    assert result.type == "tool_result"
    assert result.payload["tool"] == "get_risky_users_summary"
    assert "risky users" in result.payload["result_summary"]


def test_translate_tool_result_truncates_long_output():
    from src.streaming.event_bridge import translate

    long_output = "x" * 500
    tc = SimpleNamespace(function=SimpleNamespace(name="some_tool", output=long_output))
    step = SimpleNamespace(step_details=SimpleNamespace(tool_calls=[tc]))

    with __import__("unittest.mock", fromlist=["patch"]).patch(
        "src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent
    ):
        result = translate(FakeAgentStreamEvent.THREAD_RUN_STEP_COMPLETED, step)

    assert result is not None
    assert len(result.payload["result_summary"]) <= 203  # 200 chars + "..."


def test_translate_message_delta():
    from src.streaming.event_bridge import translate

    chunk = _make_message_delta("Analyzing sign-in logs...")

    with __import__("unittest.mock", fromlist=["patch"]).patch(
        "src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent
    ):
        result = translate(FakeAgentStreamEvent.THREAD_MESSAGE_DELTA, chunk)

    assert result is not None
    assert result.type == "agent_message"
    assert result.payload["text"] == "Analyzing sign-in logs..."


def test_translate_completed_message():
    from src.streaming.event_bridge import translate

    msg = _make_completed_message("## Executive Summary\n\nAll clear.")

    with __import__("unittest.mock", fromlist=["patch"]).patch(
        "src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent
    ):
        result = translate(FakeAgentStreamEvent.THREAD_MESSAGE_COMPLETED, msg)

    assert result is not None
    assert result.type == "done"
    assert "Executive Summary" in result.payload["response"]


def test_translate_returns_none_for_unknown_event():
    from src.streaming.event_bridge import translate

    result = translate("UNKNOWN_EVENT_TYPE", SimpleNamespace())
    assert result is None


# ---------------------------------------------------------------------------
# Fixture SSE stream (LOCAL_MODE)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fixture_stream_event_order():
    """The fixture stream must produce events in the expected order."""
    from src.streaming.sse_router import stream_agent_run

    collected = []
    async for chunk in stream_agent_run(None, None, None, local_mode=True):
        if not chunk.strip():
            continue
        lines = chunk.strip().split("\n")
        event_type = None
        data = None
        for line in lines:
            if line.startswith("event: "):
                event_type = line[7:].strip()
            if line.startswith("data: "):
                data = json.loads(line[6:].strip())
        if event_type:
            collected.append((event_type, data))

    event_types = [e[0] for e in collected]

    # Must start with agent_transfer and end with done
    assert event_types[0] == "agent_transfer"
    assert "done" in event_types

    # Must contain at least one tool_call followed eventually by tool_result
    assert "tool_call" in event_types
    assert "tool_result" in event_types
    tool_call_idx = event_types.index("tool_call")
    tool_result_idx = event_types.index("tool_result")
    assert tool_call_idx < tool_result_idx


@pytest.mark.asyncio
async def test_fixture_stream_done_payload_has_response():
    """The 'done' event must carry a non-empty 'response' field."""
    from src.streaming.sse_router import stream_agent_run

    done_payload = None
    async for chunk in stream_agent_run(None, None, None, local_mode=True):
        if "event: done" in chunk:
            for line in chunk.split("\n"):
                if line.startswith("data: "):
                    done_payload = json.loads(line[6:])
            break

    assert done_payload is not None
    response = done_payload.get("response", "")
    assert len(response) > 0
    assert "Findings" in response or "Executive Summary" in response


# ---------------------------------------------------------------------------
# New agent routing names + scenario-selectable fixture streams
# ---------------------------------------------------------------------------


def test_translate_correlation_routing_step():
    from src.streaming.event_bridge import translate

    step = _make_tool_call_step("call_correlation_agent")
    with patch("src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent):
        result = translate(FakeAgentStreamEvent.THREAD_RUN_STEP_CREATED, step)

    assert result is not None
    assert result.payload["to"] == "CorrelationAgent"


def test_translate_airuntime_routing_step():
    from src.streaming.event_bridge import translate

    step = _make_tool_call_step("call_ai_runtime_agent")
    with patch("src.streaming.event_bridge.AgentStreamEvent", FakeAgentStreamEvent):
        result = translate(FakeAgentStreamEvent.THREAD_RUN_STEP_CREATED, step)

    assert result is not None
    assert result.payload["to"] == "AIRuntimeAgent"


async def _collect_scenario(user_message: str):
    from src.streaming.sse_router import stream_agent_run

    collected = []
    async for chunk in stream_agent_run(
        None, None, None, local_mode=True, user_message=user_message
    ):
        if not chunk.strip():
            continue
        event_type = None
        data = None
        for line in chunk.strip().split("\n"):
            if line.startswith("event: "):
                event_type = line[7:].strip()
            if line.startswith("data: "):
                data = json.loads(line[6:].strip())
        if event_type:
            collected.append((event_type, data))
    return collected


@pytest.mark.asyncio
async def test_full_correlation_includes_new_agent_transfers():
    collected = await _collect_scenario("correlate all signals and hunt AI threats")
    transfers = [d.get("to") for t, d in collected if t == "agent_transfer"]
    assert "AIRuntimeAgent" in transfers
    assert "CorrelationAgent" in transfers


@pytest.mark.asyncio
async def test_full_correlation_done_mentions_mitre_and_rule_ids():
    collected = await _collect_scenario("correlate all signals")
    done = [d for t, d in collected if t == "done"][-1]
    assert "MITRE ATLAS" in done["response"]
    assert "AITD-" in done["response"]


@pytest.mark.asyncio
async def test_injection_scenario_routes_to_airuntime_only():
    collected = await _collect_scenario("hunt prompt injection in GenAI traffic")
    transfers = [d.get("to") for t, d in collected if t == "agent_transfer"]
    assert "AIRuntimeAgent" in transfers
    assert "CorrelationAgent" not in transfers


# ---------------------------------------------------------------------------
# Token-by-token report streaming (agent_message deltas precede done)
# ---------------------------------------------------------------------------


def _trailing_report_deltas(collected, line_count):
    """Return the last *line_count* agent_message delta texts before ``done``.

    The report is streamed as the final ``line_count`` agent_message events (one
    per report line, via ``_stream_report``) immediately preceding the terminal
    ``done`` event.
    """
    done_idx = max(i for i, (t, _) in enumerate(collected) if t == "done")
    deltas = [d["text"] for t, d in collected[:done_idx] if t == "agent_message"]
    return deltas[-line_count:]


@pytest.mark.asyncio
async def test_report_streams_as_agent_message_deltas_before_done():
    """The report is emitted as fast agent_message deltas before the done event."""
    collected = await _collect_scenario("correlate all signals")

    event_types = [t for t, _ in collected]
    done_idx = event_types.index("done")
    # done is last and there are agent_message deltas leading up to it
    assert done_idx == len(collected) - 1
    assert event_types[done_idx - 1] == "agent_message"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "user_message",
    [
        "correlate all signals and hunt AI threats",
        "hunt prompt injection in GenAI traffic",
        "investigate AI cost abuse",
        "compromised account investigation",
    ],
)
async def test_streamed_deltas_concatenate_to_done_response(user_message):
    """Concatenated agent_message deltas must equal the done.response report."""
    collected = await _collect_scenario(user_message)
    done = [d for t, d in collected if t == "done"][-1]

    line_count = len(done["response"].splitlines(keepends=True))
    streamed = "".join(_trailing_report_deltas(collected, line_count))
    assert streamed == done["response"]


@pytest.mark.asyncio
async def test_no_new_event_types_introduced():
    """Streaming the report must not add event types beyond the SSE contract."""
    allowed = {"agent_transfer", "tool_call", "tool_result", "agent_message", "done"}
    collected = await _collect_scenario("correlate all signals")
    assert {t for t, _ in collected} <= allowed


# ---------------------------------------------------------------------------
# Health endpoint sanity check
# ---------------------------------------------------------------------------


def test_health_endpoint(local_app_client):
    response = local_app_client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
