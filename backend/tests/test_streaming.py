"""Streaming tests: Content-based SSE translation and the LOCAL_MODE fixture stream."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from agent_framework import Content


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _update(*contents):
    """Wrap Content items in a minimal AgentResponseUpdate stand-in."""
    return SimpleNamespace(contents=list(contents))


def _call(name: str, call_id: str = "c1", arguments=None):
    return Content.from_function_call(call_id=call_id, name=name, arguments=arguments or {})


def _result(result, call_id: str = "c1"):
    return Content.from_function_result(call_id=call_id, result=result)


# ---------------------------------------------------------------------------
# translate_update — tool calls, agent transfers, results, text
# ---------------------------------------------------------------------------


def test_translate_tool_call():
    from src.streaming.event_bridge import translate_update

    events = translate_update(_update(_call("safe_query_signin_logs")), {})
    assert len(events) == 1
    assert events[0].type == "tool_call"
    assert events[0].payload["tool"] == "safe_query_signin_logs"


def test_translate_agent_routing_transfer():
    from src.streaming.event_bridge import translate_update

    events = translate_update(_update(_call("call_triage_agent")), {})
    assert events[0].type == "agent_transfer"
    assert events[0].payload["to"] == "TriageAgent"
    assert events[0].payload["from"] == "OrchestratorAgent"


def test_translate_correlation_routing():
    from src.streaming.event_bridge import translate_update

    events = translate_update(_update(_call("call_correlation_agent")), {})
    assert events[0].payload["to"] == "CorrelationAgent"


def test_translate_airuntime_routing():
    from src.streaming.event_bridge import translate_update

    events = translate_update(_update(_call("call_ai_runtime_agent")), {})
    assert events[0].payload["to"] == "AIRuntimeAgent"


def test_translate_function_result_uses_pending_name():
    from src.streaming.event_bridge import translate_update

    pending: dict[str, str] = {}
    translate_update(_update(_call("get_risky_users_summary", call_id="x1")), pending)
    events = translate_update(_update(_result("2 risky users found", call_id="x1")), pending)

    assert events[0].type == "tool_result"
    assert events[0].payload["tool"] == "get_risky_users_summary"
    assert "risky users" in events[0].payload["result_summary"]


def test_translate_result_truncates_long_output():
    from src.streaming.event_bridge import translate_update

    pending = {"x2": "some_tool"}
    events = translate_update(_update(_result("x" * 500, call_id="x2")), pending)
    assert len(events[0].payload["result_summary"]) <= 203


def test_translate_agent_result_is_suppressed():
    """A delegation's function_result must not surface as a tool_result."""
    from src.streaming.event_bridge import translate_update

    pending = {"x3": "call_triage_agent"}
    events = translate_update(_update(_result("triage brief", call_id="x3")), pending)
    assert events == []


def test_translate_text_message():
    from src.streaming.event_bridge import translate_update

    events = translate_update(_update(Content.from_text("Analyzing sign-in logs...")), {})
    assert events[0].type == "agent_message"
    assert events[0].payload["text"] == "Analyzing sign-in logs..."


def test_translate_approval_gated_tool_emits_approval_required():
    from src.streaming.event_bridge import translate_update

    events = translate_update(_update(_call("isolate_device", arguments={"device_id": "abc"})), {})
    assert events[0].type == "approval_required"
    assert events[0].payload["tool"] == "isolate_device"


def test_translate_empty_update_returns_no_events():
    from src.streaming.event_bridge import translate_update

    assert translate_update(_update(), {}) == []


# ---------------------------------------------------------------------------
# Fixture SSE stream (LOCAL_MODE)
# ---------------------------------------------------------------------------


def _parse_chunk(chunk: str):
    event_type = None
    data = None
    for line in chunk.strip().split("\n"):
        if line.startswith("event: "):
            event_type = line[7:].strip()
        if line.startswith("data: "):
            data = json.loads(line[6:].strip())
    return event_type, data


@pytest.mark.asyncio
async def test_fixture_stream_event_order():
    from src.streaming.sse_router import stream_agent_run

    collected = []
    async for chunk in stream_agent_run(None, local_mode=True):
        if not chunk.strip():
            continue
        event_type, data = _parse_chunk(chunk)
        if event_type:
            collected.append((event_type, data))

    event_types = [e[0] for e in collected]
    assert event_types[0] == "agent_transfer"
    assert "done" in event_types
    assert "tool_call" in event_types
    assert "tool_result" in event_types
    assert event_types.index("tool_call") < event_types.index("tool_result")


@pytest.mark.asyncio
async def test_fixture_stream_done_payload_has_response():
    from src.streaming.sse_router import stream_agent_run

    done_payload = None
    async for chunk in stream_agent_run(None, local_mode=True):
        if "event: done" in chunk:
            _, done_payload = _parse_chunk(chunk)
            break

    assert done_payload is not None
    response = done_payload.get("response", "")
    assert len(response) > 0
    assert "Findings" in response or "Executive Summary" in response


async def _collect_scenario(user_message: str):
    from src.streaming.sse_router import stream_agent_run

    collected = []
    async for chunk in stream_agent_run(None, user_message, local_mode=True):
        if not chunk.strip():
            continue
        event_type, data = _parse_chunk(chunk)
        if event_type:
            collected.append((event_type, data))
    return collected


@pytest.mark.asyncio
async def test_scenario_stream_starts_and_completes():
    collected = await _collect_scenario("hunt AI threats")
    event_types = [e[0] for e in collected]
    assert event_types[0] == "agent_transfer"
    assert "done" in event_types

    # Must contain at least one tool_call followed eventually by tool_result
    assert "tool_call" in event_types
    assert "tool_result" in event_types
    tool_call_idx = event_types.index("tool_call")
    tool_result_idx = event_types.index("tool_result")
    assert tool_call_idx < tool_result_idx


# ---------------------------------------------------------------------------
# Scenario-selectable fixture streams
# ---------------------------------------------------------------------------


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
    allowed = {"agent_transfer", "tool_call", "tool_result", "agent_message", "done", "approval_required"}
    collected = await _collect_scenario("correlate all signals")
    assert {t for t, _ in collected} <= allowed


# ---------------------------------------------------------------------------
# Health endpoint sanity check
# ---------------------------------------------------------------------------


def test_health_endpoint(local_app_client):
    response = local_app_client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
