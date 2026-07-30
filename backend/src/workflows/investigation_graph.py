# src/workflows/investigation_graph.py
"""Explicit graph workflows built with the Agent Framework ``WorkflowBuilder``.

These showcase the raw workflow primitives — typed function executors, edges,
conditional routing, and fan-out / fan-in — as deterministic building blocks the
fleet can compose. The executors here are pure functions (no model calls), so the
graphs run in-process and are fully testable without Azure.
"""

from __future__ import annotations

from typing import Any

from agent_framework import WorkflowBuilder, WorkflowContext, executor

# Keyword heuristics used to classify an alert's severity for routing.
_HIGH = ("critical", "admin", "privilege", "exfil", "ransomware", "impossible travel", "malicious model")
_MEDIUM = ("mfa", "brute", "anomal", "injection", "jailbreak")


def _severity(alert: str) -> str:
    text = alert.lower()
    if any(k in text for k in _HIGH):
        return "high"
    if any(k in text for k in _MEDIUM):
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Conditional-routing graph:  classify -> (deep | quick) -> report
# ---------------------------------------------------------------------------


@executor(id="classify")
async def classify(alert: str, ctx: WorkflowContext[dict]) -> None:
    """Start node: tag the alert with a routing severity."""
    await ctx.send_message({"alert": alert, "severity": _severity(alert)})


@executor(id="deep_correlation")
async def deep_correlation(payload: dict, ctx: WorkflowContext[dict]) -> None:
    """High-severity branch: run the expensive cross-signal correlation path."""
    await ctx.send_message(
        {
            "severity": payload["severity"],
            "branch": "deep_correlation",
            "detail": f"Cross-signal correlation across identity, AI runtime, Defender, and TI for: {payload['alert']}",
        }
    )


@executor(id="quick_summary")
async def quick_summary(payload: dict, ctx: WorkflowContext[dict]) -> None:
    """Low/medium-severity branch: emit a lightweight summary."""
    await ctx.send_message(
        {
            "severity": payload["severity"],
            "branch": "quick_summary",
            "detail": f"Lightweight triage summary for: {payload['alert']}",
        }
    )


@executor(id="report")
async def report(payload: dict, ctx: WorkflowContext[Any, str]) -> None:
    """Terminal node: render the routed result as the workflow output."""
    md = (
        f"## Structured Investigation\n\n"
        f"- **Severity:** {payload['severity']}\n"
        f"- **Path:** {payload['branch']}\n\n"
        f"{payload['detail']}\n"
    )
    await ctx.yield_output(md)


def build_investigation_graph():
    """Return a graph that routes an alert to a deep or quick path by severity."""
    return (
        WorkflowBuilder(start_executor=classify, name="structured-investigation")
        .add_edge(classify, deep_correlation, condition=lambda m: m.get("severity") == "high")
        .add_edge(classify, quick_summary, condition=lambda m: m.get("severity") != "high")
        .add_edge(deep_correlation, report)
        .add_edge(quick_summary, report)
        .build()
    )


async def run_investigation_graph(alert_text: str) -> str:
    """Build and run the conditional-routing graph; return the report Markdown."""
    result = await build_investigation_graph().run(alert_text)
    outputs = result.get_outputs()
    return str(outputs[0]) if outputs else ""


# ---------------------------------------------------------------------------
# Fan-out / fan-in graph:  dispatch -> [3 detectors] -> aggregate
# ---------------------------------------------------------------------------


@executor(id="dispatch")
async def dispatch(alert: str, ctx: WorkflowContext[str]) -> None:
    """Fan-out source: broadcast the alert to every detector."""
    await ctx.send_message(alert)


@executor(id="detect_identity")
async def detect_identity(alert: str, ctx: WorkflowContext[str]) -> None:
    await ctx.send_message(f"identity: reviewed sign-in risk for '{alert}'")


@executor(id="detect_ai_runtime")
async def detect_ai_runtime(alert: str, ctx: WorkflowContext[str]) -> None:
    await ctx.send_message(f"ai_runtime: scanned prompt/model abuse for '{alert}'")


@executor(id="detect_threat_intel")
async def detect_threat_intel(alert: str, ctx: WorkflowContext[str]) -> None:
    await ctx.send_message(f"threat_intel: matched indicators for '{alert}'")


@executor(id="aggregate")
async def aggregate(findings: list[str], ctx: WorkflowContext[Any, str]) -> None:
    """Fan-in target: merge the detectors' findings into one report."""
    body = "\n".join(f"- {f}" for f in findings)
    await ctx.yield_output(f"## Parallel Scan\n\n{body}\n")


def build_parallel_scan_graph():
    """Return a fan-out/fan-in graph: one dispatch, three detectors, one aggregate."""
    detectors = [detect_identity, detect_ai_runtime, detect_threat_intel]
    return (
        WorkflowBuilder(start_executor=dispatch, name="parallel-scan")
        .add_fan_out_edges(dispatch, detectors)
        .add_fan_in_edges(detectors, aggregate)
        .build()
    )


async def run_parallel_scan(alert_text: str) -> str:
    """Build and run the fan-out/fan-in graph; return the aggregated Markdown."""
    result = await build_parallel_scan_graph().run(alert_text)
    outputs = result.get_outputs()
    return str(outputs[0]) if outputs else ""
