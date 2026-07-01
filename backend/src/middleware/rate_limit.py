# src/middleware/rate_limit.py
"""Lightweight per-user (oid) sliding-window rate limiter.

Applied as a FastAPI dependency on the expensive/mutating routes: project WRITE
operations, the ``/datasources/{id}/test`` probe, and ``POST /chat`` (the one
Foundry agent-run endpoint, which spends tokens). Reads and ``/health`` are
deliberately *not* limited.

This is in-app, defence-in-depth. The equivalent (and primary) enforcement lives
at the edge in Azure API Management. The APIM policy mirrors these buckets::

    <!-- WRITE bucket: 60/min per authenticated user -->
    <rate-limit-by-key calls="60" renewal-period="60"
        counter-key="@(context.Request.Headers.GetValueOrDefault(
            "Authorization","").AsJwt()?.Claims.GetValueOrDefault("oid",""))"
        remaining-count-variable-name="remainingWrite" />

    <!-- TEST bucket: 20/min per authenticated user (probe endpoint) -->
    <rate-limit-by-key calls="20" renewal-period="60"
        counter-key="@("test:" + context.Request.Headers.GetValueOrDefault(
            "Authorization","").AsJwt()?.Claims.GetValueOrDefault("oid",""))"
        remaining-count-variable-name="remainingTest" />

    <!-- CHAT bucket: 20/min per authenticated user (Foundry agent run) -->
    <rate-limit-by-key calls="20" renewal-period="60"
        counter-key="@("chat:" + context.Request.Headers.GetValueOrDefault(
            "Authorization","").AsJwt()?.Claims.GetValueOrDefault("oid",""))"
        remaining-count-variable-name="remainingChat" />

State is a module-level store with :func:`reset` so tests stay isolated (an
autouse fixture in ``tests/conftest.py`` resets it before every test).
"""

from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import Depends, HTTPException

from ..auth.dependencies import UserContext, get_current_user
from ..config import Settings, get_settings

_WINDOW_SECONDS = 60.0

# bucket -> {user_oid -> deque[float timestamps]}. Module-level so the counters
# persist across requests within a process; reset() clears them for test isolation.
_HITS: dict[str, dict[str, deque[float]]] = defaultdict(lambda: defaultdict(deque))


def reset() -> None:
    """Clear all rate-limit counters (used by the test autouse fixture)."""
    _HITS.clear()


def _check(bucket: str, key: str, limit: int, *, now: float | None = None) -> None:
    """Record a hit for *key* in *bucket*; raise HTTP 429 when *limit* is exceeded.

    Sliding window: timestamps older than the 60s window are evicted before the
    limit is compared, so the count reflects only the trailing minute.
    """
    now = time.monotonic() if now is None else now
    hits = _HITS[bucket][key]
    cutoff = now - _WINDOW_SECONDS
    while hits and hits[0] <= cutoff:
        hits.popleft()

    if len(hits) >= limit:
        # Retry-After = seconds until the oldest hit ages out of the window.
        retry_after = max(1, int(hits[0] + _WINDOW_SECONDS - now) + 1)
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(retry_after)},
        )

    if not hits:
        # Everything aged out — drop the empty deque so the store doesn't grow
        # unbounded with idle users. (Re-created on demand by the defaultdict.)
        del _HITS[bucket][key]
        hits = _HITS[bucket][key]

    hits.append(now)


def rate_limit_write(
    user: UserContext = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> None:
    """Dependency: enforce the per-user WRITE bucket (no-op if disabled)."""
    if not settings.RATE_LIMIT_ENABLED:
        return
    _check("write", user.oid, settings.RATE_LIMIT_WRITE_PER_MIN)


def rate_limit_test(
    user: UserContext = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> None:
    """Dependency: enforce the per-user TEST-probe bucket (no-op if disabled)."""
    if not settings.RATE_LIMIT_ENABLED:
        return
    _check("test", user.oid, settings.RATE_LIMIT_TEST_PER_MIN)


def rate_limit_chat(
    user: UserContext = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> None:
    """Dependency: enforce the per-user CHAT bucket for the Foundry agent run."""
    if not settings.RATE_LIMIT_ENABLED:
        return
    _check("chat", user.oid, settings.RATE_LIMIT_CHAT_PER_MIN)
