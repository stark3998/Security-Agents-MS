# src/auth/jwt_validator.py
"""Entra ID JWT validation using JWKS with a 24-hour in-process cache."""

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx
import jwt
from fastapi import HTTPException

from ..config import Settings


@dataclass
class UserContext:
    """Decoded, verified identity extracted from an Entra ID JWT."""

    upn: str
    oid: str
    tid: str


# Module-level JWKS cache: {"keys": list[dict], "fetched_at": datetime}
_jwks_cache: dict = {}
_CACHE_TTL = timedelta(hours=24)


async def _fetch_jwks(tenant_id: str) -> list[dict]:
    """Return cached JWKS keys, refreshing if older than 24 hours."""
    now = datetime.now(tz=timezone.utc)
    if _jwks_cache and (now - _jwks_cache["fetched_at"]) < _CACHE_TTL:
        return _jwks_cache["keys"]

    url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url)
        response.raise_for_status()

    data = response.json()
    _jwks_cache["keys"] = data["keys"]
    _jwks_cache["fetched_at"] = now
    return _jwks_cache["keys"]


def _pad_base64(value: str) -> str:
    """Add missing base64 padding."""
    return value + "=" * (-len(value) % 4)


def _jwk_to_public_key(jwk: dict):  # type: ignore[return]
    """Convert a JWK dict (RSA) to a ``cryptography`` RSAPublicKey object."""
    from cryptography.hazmat.primitives.asymmetric.rsa import (
        RSAPublicNumbers,
    )

    def _decode_int(b64: str) -> int:
        return int.from_bytes(base64.urlsafe_b64decode(_pad_base64(b64)), "big")

    n = _decode_int(jwk["n"])
    e = _decode_int(jwk["e"])
    return RSAPublicNumbers(e=e, n=n).public_key()


async def validate_token(token: str, settings: Settings) -> UserContext:
    """Validate *token* against the Entra ID JWKS and return a ``UserContext``.

    Accepts both v1 (``sts.windows.net``) and v2 (``login.microsoftonline.com``)
    issuers.  Raises ``HTTPException(401)`` on any validation failure.
    """
    try:
        header = jwt.get_unverified_header(token)
    except jwt.exceptions.DecodeError as exc:
        raise HTTPException(status_code=401, detail="Invalid token header") from exc

    kid: str = header.get("kid", "")
    if not kid:
        raise HTTPException(status_code=401, detail="Token missing 'kid' header")

    tenant_id = settings.AZURE_TENANT_ID
    try:
        keys = await _fetch_jwks(tenant_id)
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Unable to fetch JWKS") from exc

    matching = [k for k in keys if k.get("kid") == kid]
    if not matching:
        # kid may have rotated; force refresh once
        _jwks_cache.clear()
        try:
            keys = await _fetch_jwks(tenant_id)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Unable to fetch JWKS") from exc
        matching = [k for k in keys if k.get("kid") == kid]

    if not matching:
        raise HTTPException(status_code=401, detail="No matching signing key found")

    public_key = _jwk_to_public_key(matching[0])

    v1_issuer = f"https://sts.windows.net/{tenant_id}/"
    v2_issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"

    payload: dict | None = None
    last_error: Exception | None = None
    for issuer in (v1_issuer, v2_issuer):
        try:
            payload = jwt.decode(
                token,
                public_key,  # type: ignore[arg-type]
                algorithms=["RS256"],
                audience=settings.ENTRA_AUDIENCE,
                issuer=issuer,
            )
            break
        except jwt.exceptions.InvalidIssuerError:
            # Try the other issuer format
            last_error = None
            continue
        except jwt.exceptions.PyJWTError as exc:
            last_error = exc
            break

    if payload is None:
        detail = str(last_error) if last_error else "Token issuer not recognised"
        raise HTTPException(status_code=401, detail=detail)

    upn: str = payload.get("upn") or payload.get("preferred_username") or payload.get("email") or ""
    oid: str = payload.get("oid", "")
    tid: str = payload.get("tid", "")

    if not oid:
        raise HTTPException(status_code=401, detail="Token missing 'oid' claim")

    return UserContext(upn=upn, oid=oid, tid=tid)
