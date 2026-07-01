"""Hardening tests: rate limiting, managed-identity policy, security headers.

Covers Items 3, 4, and 5. All run against the LOCAL_MODE app; per-test settings
tweaks use ``app.dependency_overrides[get_settings]`` (rate limit / MI policy) or
a dedicated non-LOCAL settings object (HSTS assertion).
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest

from src.config import Settings, get_settings


@contextmanager
def _override_settings(settings: Settings):
    """Temporarily point the app's ``get_settings`` dependency at *settings*."""
    from src.main import app

    app.dependency_overrides[get_settings] = lambda: settings
    try:
        yield
    finally:
        app.dependency_overrides.pop(get_settings, None)


# ---------------------------------------------------------------------------
# Item 3 — rate limiting
# ---------------------------------------------------------------------------


def test_write_rate_limit_returns_429_when_exceeded(local_app_client, local_settings):
    """Exceeding the WRITE bucket returns 429 with a Retry-After header."""
    tight = local_settings.model_copy(update={"RATE_LIMIT_WRITE_PER_MIN": 3})
    with _override_settings(tight):
        codes = [
            local_app_client.post("/api/projects", json={"name": f"P{i}"}).status_code
            for i in range(5)
        ]
    assert codes[:3] == [201, 201, 201]
    assert 429 in codes[3:]

    # The 429 carries Retry-After.
    with _override_settings(tight):
        # Bucket is already full from the loop above (same process, no reset).
        resp = local_app_client.post("/api/projects", json={"name": "Over"})
    assert resp.status_code == 429
    assert "Retry-After" in resp.headers


def test_under_limit_passes(local_app_client, local_settings):
    tight = local_settings.model_copy(update={"RATE_LIMIT_WRITE_PER_MIN": 3})
    with _override_settings(tight):
        r1 = local_app_client.post("/api/projects", json={"name": "A"})
        r2 = local_app_client.post("/api/projects", json={"name": "B"})
    assert r1.status_code == 201 and r2.status_code == 201


def test_limiter_resets_between_tests(local_app_client, local_settings):
    """The autouse reset fixture clears counters, so a full-bucket test before this
    one does not carry over — 3 writes here still succeed."""
    tight = local_settings.model_copy(update={"RATE_LIMIT_WRITE_PER_MIN": 3})
    with _override_settings(tight):
        codes = [
            local_app_client.post("/api/projects", json={"name": f"R{i}"}).status_code
            for i in range(3)
        ]
    assert codes == [201, 201, 201]


def test_disabled_rate_limit_never_throttles(local_app_client, local_settings):
    off = local_settings.model_copy(
        update={"RATE_LIMIT_ENABLED": False, "RATE_LIMIT_WRITE_PER_MIN": 1}
    )
    with _override_settings(off):
        codes = [
            local_app_client.post("/api/projects", json={"name": f"D{i}"}).status_code
            for i in range(5)
        ]
    assert codes == [201] * 5


def test_get_and_health_not_rate_limited_by_write_bucket(local_app_client, local_settings):
    """Reads and /health are exempt from the WRITE rate-limit bucket."""
    tight = local_settings.model_copy(update={"RATE_LIMIT_WRITE_PER_MIN": 1})
    with _override_settings(tight):
        # Many GETs never 429.
        for _ in range(5):
            assert local_app_client.get("/api/projects").status_code == 200
        # Health is exempt.
        assert local_app_client.get("/api/health").status_code == 200


def test_chat_rate_limit_returns_429_when_exceeded(local_app_client, local_settings):
    """POST /chat (the Foundry agent-run endpoint) enforces the per-user CHAT bucket."""
    tight = local_settings.model_copy(update={"RATE_LIMIT_CHAT_PER_MIN": 2})
    with _override_settings(tight):
        codes = [
            local_app_client.post("/api/chat", json={"message": "triage"}).status_code
            for _ in range(4)
        ]
    assert codes[:2] == [200, 200]
    assert 429 in codes[2:]

    with _override_settings(tight):
        over = local_app_client.post("/api/chat", json={"message": "again"})
    assert over.status_code == 429
    assert "Retry-After" in over.headers


def test_chat_under_limit_and_health_not_chat_limited(local_app_client, local_settings):
    """Under the CHAT limit /chat streams; the WRITE bucket doesn't gate /chat, and
    /health is never chat-limited."""
    tight = local_settings.model_copy(
        update={"RATE_LIMIT_CHAT_PER_MIN": 3, "RATE_LIMIT_WRITE_PER_MIN": 1}
    )
    with _override_settings(tight):
        for _ in range(3):
            assert local_app_client.post(
                "/api/chat", json={"message": "triage"}
            ).status_code == 200
        # /health stays unlimited regardless of the chat bucket.
        assert local_app_client.get("/api/health").status_code == 200


# ---------------------------------------------------------------------------
# Item 4 — managed-identity policy
# ---------------------------------------------------------------------------


def _mi_datasource(client_id: str | None = None) -> dict:
    cred: dict = {"mode": "managed_identity"}
    if client_id is not None:
        cred["managedIdentityClientId"] = client_id
    return {
        "type": "log_analytics",
        "displayName": "MI LA",
        "isPrimary": True,
        "enabled": True,
        "config": {"workspaceId": "ws-mi"},
        "credential": cred,
    }


def test_mi_policy_on_rejects_system_assigned(local_app_client, local_settings):
    strict = local_settings.model_copy(update={"REQUIRE_USER_ASSIGNED_MI": True})
    with _override_settings(strict):
        resp = local_app_client.post(
            "/api/projects",
            json={"name": "MI-1", "dataSources": [_mi_datasource()]},
        )
    assert resp.status_code == 422


def test_mi_policy_on_accepts_user_assigned(local_app_client, local_settings):
    strict = local_settings.model_copy(update={"REQUIRE_USER_ASSIGNED_MI": True})
    with _override_settings(strict):
        resp = local_app_client.post(
            "/api/projects",
            json={"name": "MI-2", "dataSources": [_mi_datasource("uami-client-id")]},
        )
    assert resp.status_code == 201
    ds = resp.json()["dataSources"][0]
    assert ds["credential"]["managedIdentityClientId"] == "uami-client-id"


def test_mi_policy_off_accepts_both(local_app_client, local_settings):
    assert local_settings.REQUIRE_USER_ASSIGNED_MI is False
    with _override_settings(local_settings):
        r_sys = local_app_client.post(
            "/api/projects",
            json={"name": "MI-3", "dataSources": [_mi_datasource()]},
        )
        r_user = local_app_client.post(
            "/api/projects",
            json={"name": "MI-4", "dataSources": [_mi_datasource("uami")]},
        )
    assert r_sys.status_code == 201
    assert r_user.status_code == 201


# ---------------------------------------------------------------------------
# Item 5 — security headers + CORS
# ---------------------------------------------------------------------------


def test_security_headers_present(local_app_client):
    resp = local_app_client.get("/api/health")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    csp = resp.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "object-src 'none'" in csp


def test_hsts_absent_in_local_mode(local_app_client):
    resp = local_app_client.get("/api/health")
    assert "Strict-Transport-Security" not in resp.headers


def test_hsts_present_in_non_local_mode():
    """The security-headers middleware emits HSTS when ``local_mode=False``.

    Tested against the factory directly on a minimal app so no production-mode
    client construction (Foundry/Cosmos/Key Vault) is triggered.
    """
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from src.middleware.security_headers import make_security_headers_middleware

    prod_app = FastAPI()
    prod_app.middleware("http")(make_security_headers_middleware(local_mode=False))

    @prod_app.get("/ping")
    async def _ping() -> dict:
        return {"ok": True}

    resp = TestClient(prod_app).get("/ping")
    assert resp.headers["Strict-Transport-Security"] == (
        "max-age=63072000; includeSubDomains"
    )
    # The base hardening headers are still present outside LOCAL_MODE.
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


def test_local_mode_middleware_omits_hsts():
    """The same factory with ``local_mode=True`` omits HSTS but keeps CSP etc."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from src.middleware.security_headers import make_security_headers_middleware

    local_app = FastAPI()
    local_app.middleware("http")(make_security_headers_middleware(local_mode=True))

    @local_app.get("/ping")
    async def _ping() -> dict:
        return {"ok": True}

    resp = TestClient(local_app).get("/ping")
    assert "Strict-Transport-Security" not in resp.headers
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
