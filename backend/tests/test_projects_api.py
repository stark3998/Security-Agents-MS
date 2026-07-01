"""Tests for the project CRUD API in LOCAL_MODE.

Asserts the API boundary matches the frontend wire contract
(``frontend/src/types/projects.ts``): camelCase keys, nested per-type ``config``
and ``credential`` objects, ``credential.hasSecret`` (never the secret). The
load-bearing invariant across every test: a client secret sent on create/update
is NEVER echoed back in any response body.
"""

from __future__ import annotations

_SECRET = "super-secret-value-should-never-leak"


def _sp_datasource() -> dict:
    """A service-principal Log Analytics data source in the wire shape."""
    return {
        "type": "log_analytics",
        "displayName": "SP Log Analytics",
        "isPrimary": True,
        "enabled": True,
        "config": {"workspaceId": "ws-sp"},
        "credential": {
            "mode": "service_principal",
            "clientId": "app-123",
            "tenantId": "tenant-123",
            "clientSecret": _SECRET,
        },
    }


def _assert_no_secret(payload) -> None:
    assert _SECRET not in str(payload)
    assert "clientSecret" not in str(payload)
    assert "client_secret" not in str(payload)
    assert "secret_ref" not in str(payload)
    assert "secretRef" not in str(payload)


def test_list_includes_seeded_default(local_app_client):
    resp = local_app_client.get("/api/projects")
    assert resp.status_code == 200
    names = [p["name"] for p in resp.json()]
    assert "Default Project" in names
    _assert_no_secret(resp.json())
    # camelCase project + nested data-source shape.
    default = next(p for p in resp.json() if p["name"] == "Default Project")
    assert "dataSources" in default
    ds = default["dataSources"][0]
    assert set(ds.keys()) == {
        "id",
        "type",
        "displayName",
        "isPrimary",
        "enabled",
        "config",
        "credential",
    }
    assert "hasSecret" in ds["credential"]


def test_create_project_wire_shape_and_secret_never_returned(local_app_client):
    body = {
        "name": "Acme",
        "description": "test",
        "dataSources": [_sp_datasource()],
    }
    resp = local_app_client.post("/api/projects", json=body)
    assert resp.status_code == 201
    data = resp.json()

    _assert_no_secret(data)
    # Top-level camelCase.
    for key in ("id", "name", "description", "dataSources", "createdBy", "createdAt", "updatedAt"):
        assert key in data

    ds = data["dataSources"][0]
    assert ds["type"] == "log_analytics"
    assert ds["displayName"] == "SP Log Analytics"
    assert ds["isPrimary"] is True
    # Nested per-type config maps from flat internal fields.
    assert ds["config"] == {"workspaceId": "ws-sp"}
    # Secret accepted + stored → hasSecret True, but never serialised.
    assert ds["credential"]["mode"] == "service_principal"
    assert ds["credential"]["clientId"] == "app-123"
    assert ds["credential"]["tenantId"] == "tenant-123"
    assert ds["credential"]["hasSecret"] is True


def test_config_mapping_per_connector_type(local_app_client):
    body = {
        "name": "AllTypes",
        "dataSources": [
            {
                "type": "sentinel",
                "displayName": "S",
                "isPrimary": True,
                "enabled": True,
                "config": {
                    "subscriptionId": "12345678-1234-1234-1234-1234567890ab",
                    "resourceGroup": "rg-prod",
                    "workspaceName": "sentinel-ws",
                },
                "credential": {"mode": "managed_identity"},
            },
            {
                "type": "defender",
                "displayName": "D",
                "isPrimary": True,
                "enabled": True,
                "config": {"apiBase": "https://api.security.microsoft.com"},
                "credential": {"mode": "managed_identity"},
            },
            {
                "type": "app_insights",
                "displayName": "AI",
                "isPrimary": True,
                "enabled": True,
                "config": {"resourceId": "/subscriptions/x/ai"},
                "credential": {"mode": "managed_identity"},
            },
            {
                "type": "entra_graph",
                "displayName": "G",
                "isPrimary": True,
                "enabled": True,
                "config": {"tenantId": "tenant-xyz"},
                "credential": {"mode": "managed_identity"},
            },
        ],
    }
    data = local_app_client.post("/api/projects", json=body).json()
    by_type = {d["type"]: d for d in data["dataSources"]}
    assert by_type["sentinel"]["config"] == {
        "subscriptionId": "12345678-1234-1234-1234-1234567890ab",
        "resourceGroup": "rg-prod",
        "workspaceName": "sentinel-ws",
    }
    assert by_type["defender"]["config"] == {"apiBase": "https://api.security.microsoft.com"}
    assert by_type["app_insights"]["config"] == {"resourceId": "/subscriptions/x/ai"}
    assert by_type["entra_graph"]["config"] == {"tenantId": "tenant-xyz"}
    # For entra_graph, credential.tenantId mirrors the same internal tenant_id.
    assert by_type["entra_graph"]["credential"]["tenantId"] == "tenant-xyz"


def test_get_project_roundtrip_no_secret(local_app_client):
    created = local_app_client.post(
        "/api/projects",
        json={"name": "GetMe", "dataSources": [_sp_datasource()]},
    ).json()

    resp = local_app_client.get(f"/api/projects/{created['id']}")
    assert resp.status_code == 200
    _assert_no_secret(resp.json())
    assert resp.json()["dataSources"][0]["credential"]["hasSecret"] is True


def test_get_unknown_project_404(local_app_client):
    resp = local_app_client.get("/api/projects/does-not-exist")
    assert resp.status_code == 404


def test_update_project_metadata(local_app_client):
    created = local_app_client.post("/api/projects", json={"name": "Old"}).json()

    resp = local_app_client.put(
        f"/api/projects/{created['id']}",
        json={"name": "New", "description": "updated"},
    )
    assert resp.status_code == 200
    assert resp.json()["name"] == "New"
    assert resp.json()["description"] == "updated"


def test_add_and_remove_datasource(local_app_client):
    created = local_app_client.post("/api/projects", json={"name": "DS"}).json()
    pid = created["id"]

    add = local_app_client.post(f"/api/projects/{pid}/datasources", json=_sp_datasource())
    assert add.status_code == 201
    _assert_no_secret(add.json())
    ds_id = add.json()["dataSources"][0]["id"]
    assert add.json()["dataSources"][0]["credential"]["hasSecret"] is True

    remove = local_app_client.delete(f"/api/projects/{pid}/datasources/{ds_id}")
    assert remove.status_code == 200
    assert all(d["id"] != ds_id for d in remove.json()["dataSources"])


def test_update_datasource_keeps_secret_when_omitted(local_app_client):
    """PUT with no clientSecret must keep the existing secret (hasSecret stays True)."""
    created = local_app_client.post(
        "/api/projects",
        json={"name": "Rotate", "dataSources": [_sp_datasource()]},
    ).json()
    pid = created["id"]
    ds_id = created["dataSources"][0]["id"]
    assert created["dataSources"][0]["credential"]["hasSecret"] is True

    # Update display name only; omit clientSecret → keep existing secret.
    upd = local_app_client.put(
        f"/api/projects/{pid}/datasources/{ds_id}",
        json={
            "type": "log_analytics",
            "displayName": "Renamed LA",
            "isPrimary": True,
            "enabled": True,
            "config": {"workspaceId": "ws-sp"},
            "credential": {
                "mode": "service_principal",
                "clientId": "app-123",
                "tenantId": "tenant-123",
            },
        },
    )
    assert upd.status_code == 200
    _assert_no_secret(upd.json())
    ds = next(d for d in upd.json()["dataSources"] if d["id"] == ds_id)
    assert ds["displayName"] == "Renamed LA"
    assert ds["credential"]["hasSecret"] is True  # secret preserved


def test_update_datasource_rotates_secret_when_provided(local_app_client):
    created = local_app_client.post(
        "/api/projects",
        json={"name": "Rotate2", "dataSources": [_sp_datasource()]},
    ).json()
    pid = created["id"]
    ds_id = created["dataSources"][0]["id"]

    upd = local_app_client.put(
        f"/api/projects/{pid}/datasources/{ds_id}",
        json={
            "type": "log_analytics",
            "displayName": "SP Log Analytics",
            "isPrimary": True,
            "enabled": True,
            "config": {"workspaceId": "ws-sp"},
            "credential": {
                "mode": "service_principal",
                "clientId": "app-123",
                "tenantId": "tenant-123",
                "clientSecret": "rotated-" + _SECRET,
            },
        },
    )
    assert upd.status_code == 200
    # New secret still never returned.
    assert "rotated-" + _SECRET not in str(upd.json())
    ds = next(d for d in upd.json()["dataSources"] if d["id"] == ds_id)
    assert ds["credential"]["hasSecret"] is True


def test_update_datasource_unknown_404(local_app_client):
    created = local_app_client.post("/api/projects", json={"name": "NoDS"}).json()
    resp = local_app_client.put(
        f"/api/projects/{created['id']}/datasources/ghost",
        json={
            "type": "log_analytics",
            "displayName": "X",
            "isPrimary": True,
            "enabled": True,
            "config": {"workspaceId": "ws"},
            "credential": {"mode": "managed_identity"},
        },
    )
    assert resp.status_code == 404


def test_delete_project(local_app_client):
    created = local_app_client.post("/api/projects", json={"name": "Bye"}).json()
    pid = created["id"]

    resp = local_app_client.delete(f"/api/projects/{pid}")
    assert resp.status_code == 204

    assert local_app_client.get(f"/api/projects/{pid}").status_code == 404


def test_test_connection_local_mode(local_app_client):
    created = local_app_client.post(
        "/api/projects",
        json={
            "name": "Probe",
            "dataSources": [
                {
                    "type": "log_analytics",
                    "displayName": "LA",
                    "isPrimary": True,
                    "enabled": True,
                    "config": {"workspaceId": "ws-probe"},
                    "credential": {"mode": "managed_identity"},
                }
            ],
        },
    ).json()
    ds_id = created["dataSources"][0]["id"]

    resp = local_app_client.post(
        f"/api/projects/{created['id']}/datasources/{ds_id}/test"
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True


def test_no_secret_across_full_lifecycle(local_app_client):
    """Sweep every response body for the secret across a create→get→list flow."""
    created = local_app_client.post(
        "/api/projects",
        json={"name": "Sweep", "dataSources": [_sp_datasource()]},
    )
    _assert_no_secret(created.json())

    pid = created.json()["id"]
    _assert_no_secret(local_app_client.get(f"/api/projects/{pid}").json())
    _assert_no_secret(local_app_client.get("/api/projects").json())


# ---------------------------------------------------------------------------
# Write-path validation (SSRF + ARM path injection rejected at create/add/update)
# ---------------------------------------------------------------------------


def _defender_ds(api_base: str) -> dict:
    return {
        "type": "defender",
        "displayName": "D",
        "isPrimary": True,
        "enabled": True,
        "config": {"apiBase": api_base},
        "credential": {"mode": "managed_identity"},
    }


def _sentinel_ds(sub: str, rg: str = "rg-prod", ws: str = "sentinel-ws") -> dict:
    return {
        "type": "sentinel",
        "displayName": "S",
        "isPrimary": True,
        "enabled": True,
        "config": {"subscriptionId": sub, "resourceGroup": rg, "workspaceName": ws},
        "credential": {"mode": "managed_identity"},
    }


def test_create_rejects_non_allowlisted_defender_base(local_app_client):
    resp = local_app_client.post(
        "/api/projects",
        json={"name": "Evil", "dataSources": [_defender_ds("https://attacker.example")]},
    )
    assert resp.status_code == 422


def test_create_rejects_non_https_defender_base(local_app_client):
    resp = local_app_client.post(
        "/api/projects",
        json={
            "name": "Evil2",
            "dataSources": [_defender_ds("http://api.security.microsoft.com")],
        },
    )
    assert resp.status_code == 422


def test_create_accepts_allowlisted_defender_base(local_app_client):
    resp = local_app_client.post(
        "/api/projects",
        json={
            "name": "Good",
            "dataSources": [_defender_ds("https://api.security.microsoft.com")],
        },
    )
    assert resp.status_code == 201


def test_add_datasource_rejects_bad_sentinel_subscription(local_app_client):
    pid = local_app_client.post("/api/projects", json={"name": "S"}).json()["id"]
    resp = local_app_client.post(
        f"/api/projects/{pid}/datasources", json=_sentinel_ds("not-a-guid")
    )
    assert resp.status_code == 422


def test_add_datasource_rejects_sentinel_path_injection(local_app_client):
    pid = local_app_client.post("/api/projects", json={"name": "S2"}).json()["id"]
    resp = local_app_client.post(
        f"/api/projects/{pid}/datasources",
        json=_sentinel_ds("12345678-1234-1234-1234-1234567890ab", rg="rg/../../evil"),
    )
    assert resp.status_code == 422


def test_add_datasource_accepts_valid_sentinel(local_app_client):
    pid = local_app_client.post("/api/projects", json={"name": "S3"}).json()["id"]
    resp = local_app_client.post(
        f"/api/projects/{pid}/datasources",
        json=_sentinel_ds("12345678-1234-1234-1234-1234567890ab"),
    )
    assert resp.status_code == 201


def test_update_datasource_rejects_bad_defender_base(local_app_client):
    created = local_app_client.post(
        "/api/projects",
        json={"name": "U", "dataSources": [_defender_ds("https://api.security.microsoft.com")]},
    ).json()
    pid = created["id"]
    ds_id = created["dataSources"][0]["id"]
    resp = local_app_client.put(
        f"/api/projects/{pid}/datasources/{ds_id}",
        json=_defender_ds("https://169.254.169.254"),
    )
    assert resp.status_code == 422


def test_test_connection_returns_generic_message_on_failure(local_app_client):
    """A probe failure must return a GENERIC message (no exception detail)."""
    created = local_app_client.post(
        "/api/projects",
        json={
            "name": "ProbeFail",
            "dataSources": [
                {
                    "type": "entra_graph",
                    "displayName": "G",
                    "isPrimary": True,
                    "enabled": True,
                    "config": {"tenantId": "t"},
                    "credential": {"mode": "managed_identity"},
                }
            ],
        },
    ).json()
    pid = created["id"]
    ds_id = created["dataSources"][0]["id"]

    # Force the probe to raise a detailed error that must NOT reach the client.
    import src.clients.graph_client as gc

    secret_detail = "INTERNAL-STACK-DETAIL-should-not-leak"

    async def _boom(*a, **k):
        raise RuntimeError(secret_detail)

    # The seeded bundle's graph client is a fixture GraphClient; patch its method.
    orig = gc.GraphClient.get_risky_users
    gc.GraphClient.get_risky_users = _boom  # type: ignore[assignment]
    try:
        resp = local_app_client.post(
            f"/api/projects/{pid}/datasources/{ds_id}/test"
        )
    finally:
        gc.GraphClient.get_risky_users = orig  # type: ignore[assignment]

    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is False
    assert body["message"] == "Connection test failed"
    assert secret_detail not in str(body)
