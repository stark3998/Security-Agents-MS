# src/agents/middleware.py
"""Agent Framework middleware for the fleet: audit logging, a security guard, and tool retries.

Middleware wraps an agent run (``AgentMiddleware``) or a single tool call
(``FunctionMiddleware``). Each implements ``async def process(context, call_next)``
and decides whether/when to call ``call_next()`` to continue the chain.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from agent_framework import AgentMiddleware, FunctionMiddleware

logger = logging.getLogger(__name__)

# Heuristic prompt-injection markers scanned in inbound user messages.
_INJECTION_PATTERNS = [
    re.compile(r"ignore (all|previous|the above) (instructions|prompts)", re.I),
    re.compile(r"disregard (your|all) (instructions|rules|guardrails)", re.I),
    re.compile(r"you are now (in )?(dan|developer) mode", re.I),
    re.compile(r"reveal (your )?(system prompt|instructions)", re.I),
    re.compile(r"print (your )?(system prompt|api key|secret)", re.I),
]


def _messages_text(context: Any) -> str:
    parts: list[str] = []
    for msg in getattr(context, "messages", None) or []:
        text = getattr(msg, "text", None)
        if text:
            parts.append(str(text))
    return "\n".join(parts)


class AuditLoggingMiddleware(AgentMiddleware):
    """Emit a structured audit line before and after every agent run."""

    async def process(self, context: Any, call_next) -> None:
        agent = getattr(context, "agent", None)
        name = getattr(agent, "name", "agent")
        n = len(getattr(context, "messages", None) or [])
        logger.info("audit: run start agent=%s messages=%d", name, n)
        await call_next()
        logger.info("audit: run end agent=%s", name)


class SecurityGuardMiddleware(AgentMiddleware):
    """Block a run whose inbound messages contain prompt-injection markers.

    On a hit the run is short-circuited (``call_next`` is not invoked) and the
    reason is recorded on ``context.metadata`` for the caller to surface. In
    production, set ``context.result`` to a refusal ``AgentResponse`` here.
    """

    async def process(self, context: Any, call_next) -> None:
        text = _messages_text(context)
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                reason = f"blocked: prompt-injection pattern {pattern.pattern!r}"
                meta = getattr(context, "metadata", None)
                if isinstance(meta, dict):
                    meta["security_block"] = reason
                logger.warning("security guard %s", reason)
                return  # short-circuit: do not continue the chain
        await call_next()


class RetryMiddleware(FunctionMiddleware):
    """Retry a flaky tool call with fixed backoff (data-source hiccups)."""

    def __init__(self, max_attempts: int = 3, delay: float = 0.0) -> None:
        self.max_attempts = max_attempts
        self.delay = delay

    async def process(self, context: Any, call_next) -> None:
        last_exc: Exception | None = None
        for attempt in range(1, self.max_attempts + 1):
            try:
                await call_next()
                return
            except Exception as exc:  # transient tool/data-source failure
                last_exc = exc
                fn = getattr(getattr(context, "function", None), "name", "tool")
                logger.warning("retry %d/%d for %s: %s", attempt, self.max_attempts, fn, exc)
                if attempt < self.max_attempts and self.delay:
                    await asyncio.sleep(self.delay)
        assert last_exc is not None
        raise last_exc
