"""Tests for the global unhandled-exception handler in src.main.

Verifies that a route raising an *uncaught, non-HTTPException* error still
returns a JSON body shaped like ``{"detail": ...}`` (never Starlette's default
plain-text 500), and that the amount of detail exposed is gated by
environment: full exception info in LOCAL_MODE/dev, a generic message in
production. ``HTTPException`` paths (e.g. the existing 404s in
``routers/projects.py``) are untouched by this handler and are not re-tested
here.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

from azure.cosmos.exceptions import CosmosResourceNotFoundError
from fastapi.testclient import TestClient

from src.auth.dependencies import get_current_user
from src.auth.jwt_validator import UserContext

_ADMIN_USER = UserContext(
    upn="admin@contoso.com",
    oid="admin-oid",
    tid="test-tenant-id",
    roles=["admin"],
    scopes=[],
)


def _failing_client(monkeypatch, settings_obj) -> TestClient:
    """Build a TestClient wired to *settings_obj*, whose GET /api/projects/{id}
    raises an unhandled ``CosmosResourceNotFoundError`` from the repository
    layer (mirroring the bug this handler was added to fix).

    Uses ``raise_server_exceptions=False`` so the client returns the handler's
    JSON response instead of re-raising the exception into the test process.
    """
    with (
        patch("src.clients.foundry_client.FoundryChatClient", MagicMock(), create=True),
        patch("src.clients.graph_client.GraphServiceClient", MagicMock(), create=True),
        patch(
            "src.clients.log_analytics_client.LogsQueryClient", MagicMock(), create=True
        ),
        patch("src.persistence.repository.CosmosClient", MagicMock(), create=True),
        patch("src.persistence.secrets.SecretClient", MagicMock(), create=True),
        patch("src.main.get_settings", return_value=settings_obj),
    ):
        import src.main as main_module

    # The module-global ``settings`` used by the handler is only assigned once,
    # at first import of src.main; force it to the settings under test so the
    # LOCAL_MODE/ENVIRONMENT gating reflects this test's fixture regardless of
    # import order across the test session.
    monkeypatch.setattr(main_module, "settings", settings_obj)

    from src.routers import projects as projects_module

    failing_repo = AsyncMock()
    failing_repo.get.side_effect = CosmosResourceNotFoundError(
        message='(NotFound) Message: {"Errors":["Owner resource does not exist"]}'
    )
    monkeypatch.setitem(
        main_module.app.dependency_overrides,
        projects_module.get_repo,
        lambda: failing_repo,
    )
    # Bypass real JWT validation (irrelevant to this handler) so the request
    # reaches the route body and triggers the failing repository call.
    monkeypatch.setitem(
        main_module.app.dependency_overrides, get_current_user, lambda: _ADMIN_USER
    )

    return TestClient(main_module.app, raise_server_exceptions=False)


def test_unhandled_exception_returns_json_detail_in_dev(local_settings, monkeypatch):
    """LOCAL_MODE/dev: response is JSON with the real exception class + message."""
    client = _failing_client(monkeypatch, local_settings)

    resp = client.get("/api/projects/default")

    assert resp.status_code == 500
    body = resp.json()
    assert body["detail"]
    assert "CosmosResourceNotFoundError" in body["detail"]
    assert "Owner resource does not exist" in body["detail"]


def test_unhandled_exception_returns_generic_detail_in_production(
    prod_settings, monkeypatch
):
    """Production: response is JSON but reveals no internals, only a reference id."""
    client = _failing_client(monkeypatch, prod_settings)

    resp = client.get("/api/projects/default")

    assert resp.status_code == 500
    body = resp.json()
    assert body["detail"]
    assert "CosmosResourceNotFoundError" not in body["detail"]
    assert "Owner resource does not exist" not in body["detail"]
    assert "Reference" in body["detail"]
