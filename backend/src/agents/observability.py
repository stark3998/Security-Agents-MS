# src/agents/observability.py
"""OpenTelemetry instrumentation for the fleet.

The Agent Framework emits GenAI spans/metrics for agent runs, tool calls, and
workflows. ``configure_observability`` turns instrumentation on; exporters are
driven by ``OTEL_EXPORTER_OTLP_*`` env vars (point them at the App Insights /
OTLP collector). Sensitive data (prompt/response bodies) is off by default.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def configure_observability(*, enable_sensitive: bool = False) -> bool:
    """Enable Agent Framework OpenTelemetry instrumentation.

    Returns True if instrumentation was enabled, False if the observability
    extra is unavailable. Safe to call once at startup.
    """
    try:
        from agent_framework.observability import enable_instrumentation
    except Exception as exc:  # observability extra not installed
        logger.warning("observability unavailable: %s", exc)
        return False

    enable_instrumentation(enable_sensitive_data=enable_sensitive)
    logger.info("Agent Framework instrumentation enabled (sensitive=%s)", enable_sensitive)
    return True
