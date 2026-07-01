"""Owner/admin RBAC tests for the projects API (Item 2).

A user is an admin iff they hold the configured admin role. Otherwise they may
only see/manage projects they own (``owner_oid == oid``); every unauthorized
access returns **404** (never 403) so existence is not leaked.

Uses ``app.dependency_overrides[get_current_user]`` to mint callers with distinct
oids/roles against the LOCAL_MODE in-memory repository.
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest

from src.auth.dependencies import get_current_user
from src.auth.jwt_validator import UserContext


def _user(oid: str, roles: list[str] | None = None) -> UserContext:
    """Mint a UserContext with a given oid and optional roles."""
    return UserContext(
        upn=f"{oid}@contoso.com",
        oid=oid,
        tid="tenant",
        roles=roles or [],
        scopes=[],
    )


_ALICE = _user("oid-alice")
_BOB = _user("oid-bob")
_ADMIN = _user("oid-admin", roles=["admin"])


@contextmanager
def _as(client, user: UserContext):
    """Temporarily override the current user on the app under test."""
    from src.main import app

    app.dependency_overrides[get_current_user] = lambda: user
    try:
        yield client
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def _create_project(client, user: UserContext, name: str) -> dict:
    with _as(client, user):
        resp = client.post("/api/projects", json={"name": name})
    assert resp.status_code == 201
    return resp.json()


# ---------------------------------------------------------------------------
# owner_oid surfaced on create
# ---------------------------------------------------------------------------


def test_create_sets_owner_oid(local_app_client):
    proj = _create_project(local_app_client, _ALICE, "Alice-1")
    assert proj["ownerOid"] == "oid-alice"


# ---------------------------------------------------------------------------
# list scoping
# ---------------------------------------------------------------------------


def test_list_non_admin_sees_only_own(local_app_client):
    _create_project(local_app_client, _ALICE, "Alice-A")
    _create_project(local_app_client, _BOB, "Bob-B")

    with _as(local_app_client, _ALICE):
        names = {p["name"] for p in local_app_client.get("/api/projects").json()}

    assert "Alice-A" in names
    assert "Bob-B" not in names
    # The seeded "Default Project" has no owner and Alice is not admin.
    assert "Default Project" not in names


def test_list_admin_sees_all(local_app_client):
    _create_project(local_app_client, _ALICE, "Alice-C")
    _create_project(local_app_client, _BOB, "Bob-C")

    with _as(local_app_client, _ADMIN):
        names = {p["name"] for p in local_app_client.get("/api/projects").json()}

    assert {"Alice-C", "Bob-C"}.issubset(names)


# ---------------------------------------------------------------------------
# non-owner non-admin gets 404 on every project route
# ---------------------------------------------------------------------------


def test_non_owner_get_404(local_app_client):
    proj = _create_project(local_app_client, _ALICE, "Alice-Get")
    with _as(local_app_client, _BOB):
        assert local_app_client.get(f"/api/projects/{proj['id']}").status_code == 404


def test_non_owner_update_404(local_app_client):
    proj = _create_project(local_app_client, _ALICE, "Alice-Upd")
    with _as(local_app_client, _BOB):
        resp = local_app_client.put(
            f"/api/projects/{proj['id']}", json={"name": "hijack"}
        )
    assert resp.status_code == 404


def test_non_owner_delete_404(local_app_client):
    proj = _create_project(local_app_client, _ALICE, "Alice-Del")
    with _as(local_app_client, _BOB):
        assert local_app_client.delete(f"/api/projects/{proj['id']}").status_code == 404


def test_non_owner_add_datasource_404(local_app_client):
    proj = _create_project(local_app_client, _ALICE, "Alice-DS")
    ds = {
        "type": "log_analytics",
        "displayName": "LA",
        "isPrimary": True,
        "enabled": True,
        "config": {"workspaceId": "ws"},
        "credential": {"mode": "managed_identity"},
    }
    with _as(local_app_client, _BOB):
        resp = local_app_client.post(
            f"/api/projects/{proj['id']}/datasources", json=ds
        )
    assert resp.status_code == 404


def test_non_owner_test_probe_404(local_app_client):
    ds = {
        "type": "log_analytics",
        "displayName": "LA",
        "isPrimary": True,
        "enabled": True,
        "config": {"workspaceId": "ws"},
        "credential": {"mode": "managed_identity"},
    }
    with _as(local_app_client, _ALICE):
        proj = local_app_client.post(
            "/api/projects", json={"name": "Alice-Probe", "dataSources": [ds]}
        ).json()
    ds_id = proj["dataSources"][0]["id"]
    with _as(local_app_client, _BOB):
        resp = local_app_client.post(
            f"/api/projects/{proj['id']}/datasources/{ds_id}/test"
        )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# owner + admin positive paths
# ---------------------------------------------------------------------------


def test_owner_can_manage_own(local_app_client):
    proj = _create_project(local_app_client, _ALICE, "Alice-Own")
    with _as(local_app_client, _ALICE):
        assert local_app_client.get(f"/api/projects/{proj['id']}").status_code == 200
        upd = local_app_client.put(
            f"/api/projects/{proj['id']}", json={"name": "Alice-Own-2"}
        )
        assert upd.status_code == 200 and upd.json()["name"] == "Alice-Own-2"
        assert local_app_client.delete(f"/api/projects/{proj['id']}").status_code == 204


def test_admin_can_manage_any(local_app_client):
    proj = _create_project(local_app_client, _ALICE, "Alice-Adm")
    with _as(local_app_client, _ADMIN):
        assert local_app_client.get(f"/api/projects/{proj['id']}").status_code == 200
        upd = local_app_client.put(
            f"/api/projects/{proj['id']}", json={"description": "by admin"}
        )
        assert upd.status_code == 200
        assert local_app_client.delete(f"/api/projects/{proj['id']}").status_code == 204
