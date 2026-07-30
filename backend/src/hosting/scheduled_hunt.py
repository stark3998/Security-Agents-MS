# src/hosting/scheduled_hunt.py
"""Scheduled threat-hunt entrypoint for serverless hosting.

The fleet's interactive path is the FastAPI SSE chat. For unattended,
time-triggered hunts (e.g. an Azure Functions timer trigger or a Durable Task
orchestration), this module builds the hunt request and drives the orchestrator.
The Azure Functions / Durable wiring lives in the deployment layer; these
helpers are the framework-agnostic core, so they unit-test without a runtime.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime, timezone


def build_scheduled_hunt_request(now: datetime | None = None) -> str:
    """Return the prompt for an unattended, proactive threat hunt at *now*."""
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        f"Scheduled proactive threat hunt at {stamp}. Run all AI detections and "
        "correlate all signals across identity, AI runtime, Defender, and threat "
        "intel for the last 24 hours; produce a findings report."
    )


async def run_scheduled_hunt(
    runner: Callable[[str], Awaitable[str]],
    now: datetime | None = None,
) -> str:
    """Execute a scheduled hunt via *runner* (an orchestrator invocation).

    runner: an async callable that takes the hunt request and returns the report
    (e.g. a thin wrapper over ``orchestrator_agent.run(...)``).
    """
    request = build_scheduled_hunt_request(now)
    return await runner(request)
