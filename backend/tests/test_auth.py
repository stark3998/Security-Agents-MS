"""Auth tests: JWT validation, JWKS cache, and LOCAL_MODE bypass."""

from __future__ import annotations

import base64
import time
from unittest.mock import AsyncMock, patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from fastapi import HTTPException


# ---------------------------------------------------------------------------
# Helpers: build a minimal JWKS from the test public key
# ---------------------------------------------------------------------------


def _int_to_base64url(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode()


def make_jwks(public_key, kid: str = "test-kid-1") -> dict:
    pub_numbers: RSAPublicNumbers = public_key.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": kid,
                "use": "sig",
                "alg": "RS256",
                "n": _int_to_base64url(pub_numbers.n),
                "e": _int_to_base64url(pub_numbers.e),
            }
        ]
    }


def make_token(
    private_key,
    *,
    kid: str = "test-kid-1",
    audience: str = "test-audience",
    issuer: str = "https://sts.windows.net/test-tenant-id/",
    exp_offset: int = 3600,
    extra_claims: dict | None = None,
) -> str:
    now = int(time.time())
    payload = {
        "sub": "test-subject",
        "oid": "test-oid-123",
        "tid": "test-tenant-id",
        "upn": "alice@contoso.com",
        "aud": audience,
        "iss": issuer,
        "iat": now,
        "exp": now + exp_offset,
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(
        payload,
        private_key,
        algorithm="RS256",
        headers={"kid": kid},
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_valid_token_returns_user_context(rsa_private_key, prod_settings):
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()  # ensure fresh fetch

    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key)

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        user = await validate_token(token, prod_settings)

    assert user.upn == "alice@contoso.com"
    assert user.oid == "test-oid-123"
    assert user.tid == "test-tenant-id"


@pytest.mark.asyncio
async def test_expired_token_raises_401(rsa_private_key, prod_settings):
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()

    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key, exp_offset=-60)  # already expired

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        with pytest.raises(HTTPException) as exc_info:
            await validate_token(token, prod_settings)

    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_wrong_audience_raises_401(rsa_private_key, prod_settings):
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()

    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key, audience="wrong-audience")

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        with pytest.raises(HTTPException) as exc_info:
            await validate_token(token, prod_settings)

    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_v2_issuer_accepted(rsa_private_key, prod_settings):
    """v2.0 issuer format (login.microsoftonline.com) should be accepted."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()

    jwks = make_jwks(rsa_private_key)
    v2_issuer = f"https://login.microsoftonline.com/{prod_settings.AZURE_TENANT_ID}/v2.0"
    token = make_token(rsa_private_key, issuer=v2_issuer)

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        user = await validate_token(token, prod_settings)

    assert user.oid == "test-oid-123"


@pytest.mark.asyncio
async def test_unknown_kid_raises_401(rsa_private_key, prod_settings):
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()

    # JWKS contains key with different kid
    jwks_with_other_kid = make_jwks(rsa_private_key, kid="other-kid")
    token = make_token(rsa_private_key, kid="test-kid-1")  # kid not in JWKS

    with patch(
        "src.auth.jwt_validator._fetch_jwks",
        AsyncMock(return_value=jwks_with_other_kid["keys"]),
    ):
        with pytest.raises(HTTPException) as exc_info:
            await validate_token(token, prod_settings)

    assert exc_info.value.status_code == 401


def test_local_mode_bypasses_auth(local_settings):
    """LOCAL_MODE=True must return a mock user without any token."""
    from src.auth.dependencies import get_current_user
    from src.auth.jwt_validator import UserContext
    import asyncio

    async def _run():
        user = await get_current_user(credentials=None, settings=local_settings)
        return user

    user = asyncio.run(_run())
    assert user.upn == "dev-user@contoso.com"


@pytest.mark.asyncio
async def test_missing_oid_claim_raises_401(rsa_private_key, prod_settings):
    """A token without 'oid' claim must be rejected."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()

    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key, extra_claims={"oid": ""})

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        with pytest.raises(HTTPException) as exc_info:
            await validate_token(token, prod_settings)

    assert exc_info.value.status_code == 401


# ---------------------------------------------------------------------------
# Roles / scopes extraction + configurable enforcement (Item 1)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_roles_and_scopes_extracted(rsa_private_key, prod_settings):
    """The ``roles`` claim and space-delimited ``scp`` claim populate the context."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()
    jwks = make_jwks(rsa_private_key)
    token = make_token(
        rsa_private_key,
        extra_claims={"roles": ["admin", "reader"], "scp": "Project.Read Project.Write"},
    )

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        user = await validate_token(token, prod_settings)

    assert user.roles == ["admin", "reader"]
    assert user.scopes == ["Project.Read", "Project.Write"]


@pytest.mark.asyncio
async def test_roles_scopes_default_empty(rsa_private_key, prod_settings):
    """A token without roles/scp yields empty lists (no enforcement configured)."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    _jwks_cache.clear()
    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key)

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        user = await validate_token(token, prod_settings)

    assert user.roles == []
    assert user.scopes == []


@pytest.mark.asyncio
async def test_required_scope_present_passes(rsa_private_key, prod_settings, monkeypatch):
    """Token carrying a required scope is accepted."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    monkeypatch.setattr(prod_settings, "ENTRA_REQUIRED_SCOPES", "Project.Write")
    _jwks_cache.clear()
    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key, extra_claims={"scp": "Project.Read Project.Write"})

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        user = await validate_token(token, prod_settings)

    assert user.oid == "test-oid-123"


@pytest.mark.asyncio
async def test_required_scope_missing_raises_403(rsa_private_key, prod_settings, monkeypatch):
    """Token missing every required scope (and role) is rejected with 403."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    monkeypatch.setattr(prod_settings, "ENTRA_REQUIRED_SCOPES", "Project.Write")
    _jwks_cache.clear()
    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key, extra_claims={"scp": "Project.Read"})

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        with pytest.raises(HTTPException) as exc_info:
            await validate_token(token, prod_settings)

    assert exc_info.value.status_code == 403


@pytest.mark.asyncio
async def test_required_role_present_passes(rsa_private_key, prod_settings, monkeypatch):
    """A required role satisfies enforcement even without any required scope."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    monkeypatch.setattr(prod_settings, "ENTRA_REQUIRED_SCOPES", "Project.Write")
    monkeypatch.setattr(prod_settings, "ENTRA_REQUIRED_ROLES", "fleet.admin")
    _jwks_cache.clear()
    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key, extra_claims={"roles": ["fleet.admin"]})

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        user = await validate_token(token, prod_settings)

    assert "fleet.admin" in user.roles


@pytest.mark.asyncio
async def test_enforcement_off_by_default_accepts_any_valid_token(rsa_private_key, prod_settings):
    """Default (no required scopes/roles) accepts any valid token (existing behavior)."""
    from src.auth.jwt_validator import validate_token, _jwks_cache

    assert prod_settings.ENTRA_REQUIRED_SCOPES == ""
    assert prod_settings.ENTRA_REQUIRED_ROLES == ""
    _jwks_cache.clear()
    jwks = make_jwks(rsa_private_key)
    token = make_token(rsa_private_key)  # no roles, no scp

    with patch("src.auth.jwt_validator._fetch_jwks", AsyncMock(return_value=jwks["keys"])):
        user = await validate_token(token, prod_settings)

    assert user.oid == "test-oid-123"


def test_local_mode_mock_user_is_admin(local_settings):
    """The LOCAL_MODE mock user carries the admin role and a stable oid."""
    from src.auth.dependencies import _MOCK_USER

    assert _MOCK_USER.roles == ["admin"]
    assert _MOCK_USER.scopes == []
    assert _MOCK_USER.oid == "00000000-0000-0000-0000-000000000001"


# ---------------------------------------------------------------------------
# JWKS refresh concurrency (Item 6) — rotation must not expose an empty cache
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_concurrent_kid_rotation_no_keyerror(rsa_private_key, prod_settings):
    """Concurrent validations during ``kid`` rotation must not raise a KeyError.

    Seeds the cache with an old kid, then fires many concurrent validations for a
    token signed with a new kid. The single-flight lock must serialise the
    clear+refetch so no coroutine ever reads a transiently empty cache.
    """
    import asyncio

    from src.auth import jwt_validator as jv
    from src.auth.jwt_validator import validate_token, _jwks_cache

    new_jwks = make_jwks(rsa_private_key, kid="new-kid")
    token = make_token(rsa_private_key, kid="new-kid")

    # Prime the cache with a stale key set (only the old kid present).
    _jwks_cache.clear()
    _jwks_cache["keys"] = make_jwks(rsa_private_key, kid="old-kid")["keys"]
    from datetime import datetime, timezone

    _jwks_cache["fetched_at"] = datetime.now(tz=timezone.utc)

    call_count = {"n": 0}

    async def _fake_fetch(_tenant):
        call_count["n"] += 1
        await asyncio.sleep(0)  # yield so tasks interleave
        _jwks_cache["keys"] = new_jwks["keys"]
        _jwks_cache["fetched_at"] = datetime.now(tz=timezone.utc)
        return new_jwks["keys"]

    with patch.object(jv, "_fetch_jwks", _fake_fetch):
        results = await asyncio.gather(
            *[validate_token(token, prod_settings) for _ in range(20)]
        )

    assert all(u.oid == "test-oid-123" for u in results)


@pytest.mark.asyncio
async def test_concurrent_ttl_expiry_refresh_is_single_flight(rsa_private_key):
    """A burst of concurrent requests after TTL expiry triggers exactly one fetch.

    Primes an *expired* cache, then fires many concurrent ``_fetch_jwks`` calls.
    The shared lock + double-check inside must serialise them so only one network
    fetch occurs and the rest reuse the freshly written cache.
    """
    import asyncio
    from datetime import datetime, timedelta, timezone

    from src.auth import jwt_validator as jv
    from src.auth.jwt_validator import _fetch_jwks, _jwks_cache

    jwks = make_jwks(rsa_private_key, kid="ttl-kid")

    # Prime an expired cache (fetched_at older than the 24h TTL).
    _jwks_cache.clear()
    _jwks_cache["keys"] = [{"kid": "stale"}]
    _jwks_cache["fetched_at"] = datetime.now(tz=timezone.utc) - timedelta(hours=48)

    call_count = {"n": 0}

    async def _fake_network(_tenant):
        call_count["n"] += 1
        await asyncio.sleep(0.01)  # hold the lock so other tasks queue behind it
        _jwks_cache.update(
            {"keys": jwks["keys"], "fetched_at": datetime.now(tz=timezone.utc)}
        )
        return jwks["keys"]

    with patch.object(jv, "_fetch_from_network", _fake_network):
        results = await asyncio.gather(*[_fetch_jwks("tenant") for _ in range(25)])

    assert call_count["n"] == 1  # exactly one network fetch for the whole burst
    assert all(r == jwks["keys"] for r in results)


@pytest.mark.asyncio
async def test_fresh_cache_skips_network_fetch(rsa_private_key):
    """A fresh (within-TTL) cache is returned without any network fetch."""
    from datetime import datetime, timezone

    from src.auth import jwt_validator as jv
    from src.auth.jwt_validator import _fetch_jwks, _jwks_cache

    _jwks_cache.clear()
    _jwks_cache["keys"] = [{"kid": "fresh"}]
    _jwks_cache["fetched_at"] = datetime.now(tz=timezone.utc)

    called = {"n": 0}

    async def _fake_network(_tenant):
        called["n"] += 1
        return [{"kid": "network"}]

    with patch.object(jv, "_fetch_from_network", _fake_network):
        keys = await _fetch_jwks("tenant")

    assert called["n"] == 0
    assert keys == [{"kid": "fresh"}]
