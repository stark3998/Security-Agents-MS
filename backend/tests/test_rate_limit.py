"""Unit tests for the per-user sliding-window rate limiter (Item 3)."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from src.middleware import rate_limit


def test_under_limit_allows():
    for i in range(5):
        rate_limit._check("write", "user-a", limit=5, now=100.0 + i)
    # 6th within the window trips the limit.
    with pytest.raises(HTTPException) as exc:
        rate_limit._check("write", "user-a", limit=5, now=105.0)
    assert exc.value.status_code == 429
    assert "Retry-After" in exc.value.headers


def test_window_slides():
    """Hits older than 60s age out, freeing capacity."""
    for i in range(3):
        rate_limit._check("write", "user-b", limit=3, now=0.0 + i)
    # At t=61 the first hit (t=0) has aged out, so one more is allowed.
    rate_limit._check("write", "user-b", limit=3, now=61.0)


def test_buckets_and_users_are_isolated():
    rate_limit._check("write", "user-c", limit=1, now=0.0)
    # Different bucket for the same user is independent.
    rate_limit._check("test", "user-c", limit=1, now=0.0)
    # Different user in the same bucket is independent.
    rate_limit._check("write", "user-d", limit=1, now=0.0)
    with pytest.raises(HTTPException):
        rate_limit._check("write", "user-c", limit=1, now=0.5)


def test_reset_clears_all_counters():
    rate_limit._check("write", "user-e", limit=1, now=0.0)
    rate_limit.reset()
    # After reset the same key is fresh again.
    rate_limit._check("write", "user-e", limit=1, now=0.0)


def test_idle_user_deques_are_pruned():
    """Once a user's hits all age out, the empty deque is dropped and re-created
    so idle users don't accumulate unbounded state."""
    rate_limit._check("write", "user-f", limit=5, now=0.0)
    assert "user-f" in rate_limit._HITS["write"]
    # A later hit past the window ages out the old one; the store must hold a
    # single fresh entry (not a lingering empty/stale deque).
    rate_limit._check("write", "user-f", limit=5, now=120.0)
    assert list(rate_limit._HITS["write"]["user-f"]) == [120.0]
