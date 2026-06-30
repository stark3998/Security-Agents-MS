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
