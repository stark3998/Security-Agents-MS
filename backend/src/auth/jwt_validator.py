# src/auth/jwt_validator.py
"""Entra ID JWT validation using JWKS with a 24-hour in-process cache."""

import asyncio
import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx
import jwt
from fastapi import HTTPException

from ..config import Settings


@dataclass
class UserContext:
    """Decoded, verified identity extracted from an Entra ID JWT.

    ``roles`` come from the ``roles`` (app-role) claim; ``scopes`` from the
    space-delimited ``scp`` (delegated-scope) claim. Both default to an empty
    list so callers can rely on the attributes without a token that carries them.
    """

    upn: str
    oid: str
    tid: str
    roles: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)


# Module-level JWKS cache: {"keys": list[dict], "fetched_at": datetime}
_jwks_cache: dict = {}
_CACHE_TTL = timedelta(hours=24)
# Serialises every cache write (TTL-expiry refresh AND kid-rotation refresh) so a
# burst of concurrent requests triggers exactly one network fetch and no reader
# ever observes a transiently empty/half-populated cache.
_jwks_refresh_lock = asyncio.Lock()


def _cache_is_fresh() -> bool:
    """True if the cache holds keys fetched within the 24h TTL."""
    if not _jwks_cache or "fetched_at" not in _jwks_cache:
        return False
    return (datetime.now(tz=timezone.utc) - _jwks_cache["fetched_at"]) < _CACHE_TTL


async def _fetch_from_network(tenant_id: str) -> list[dict]:
    """Fetch JWKS from the tenant discovery endpoint and swap it into the cache.

    The fresh mapping is built fully and assigned atomically so no concurrent
    reader ever sees a half-populated cache.
    """
    url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url)
        response.raise_for_status()

    data = response.json()
    _jwks_cache.update({"keys": data["keys"], "fetched_at": datetime.now(tz=timezone.utc)})
    return _jwks_cache["keys"]


async def _fetch_jwks(tenant_id: str) -> list[dict]:
    """Return cached JWKS keys, refreshing (single-flight) if past the 24h TTL.

    On a fresh cache this returns immediately with no lock. On expiry, callers
    serialise on ``_jwks_refresh_lock`` and double-check freshness inside it, so a
    burst of concurrent post-expiry requests triggers exactly one network fetch;
    the rest reuse the freshly written cache.
    """
    if _cache_is_fresh():
        return _jwks_cache["keys"]

    async with _jwks_refresh_lock:
        # Another coroutine may have refreshed while we waited for the lock.
        if _cache_is_fresh():
            return _jwks_cache["keys"]
        return await _fetch_from_network(tenant_id)


async def _refresh_jwks(tenant_id: str) -> list[dict]:
    """Force a single-flight JWKS refresh (used on ``kid`` rotation).

    Unlike :func:`_fetch_jwks` this bypasses the freshness check (the keys may be
    within TTL yet stale because a new signing key was rotated in), but it still
    serialises on the shared lock: if another coroutine refreshed while we waited,
    its newer result is reused instead of fetching again.
    """
    fetched_before = _jwks_cache.get("fetched_at")
    async with _jwks_refresh_lock:
        # Another waiter may have already refreshed; if so, reuse it.
        if _jwks_cache.get("fetched_at") != fetched_before and _jwks_cache.get("keys"):
            return _jwks_cache["keys"]
        return await _fetch_from_network(tenant_id)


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
        # kid may have rotated; force a single-flight refresh once
        try:
            keys = await _refresh_jwks(tenant_id)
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

    roles = _claim_roles(payload)
    scopes = _claim_scopes(payload)

    _enforce_scopes_roles(scopes, roles, settings)

    return UserContext(upn=upn, oid=oid, tid=tid, roles=roles, scopes=scopes)


# ---------------------------------------------------------------------------
# Claim extraction + scope/role enforcement
# ---------------------------------------------------------------------------


def _claim_roles(payload: dict) -> list[str]:
    """Return the token's app ``roles`` claim as a list (empty if absent)."""
    raw = payload.get("roles", [])
    if isinstance(raw, str):
        return [raw] if raw else []
    return [str(r) for r in raw]


def _claim_scopes(payload: dict) -> list[str]:
    """Return the token's delegated scopes from the space-delimited ``scp`` claim."""
    raw = payload.get("scp", "")
    if isinstance(raw, list):
        return [str(s) for s in raw]
    return raw.split() if raw else []


def _parse_required(raw: str) -> set[str]:
    """Parse a space/comma-separated required-scopes/roles setting into a set."""
    return {p.strip() for p in raw.replace(",", " ").split() if p.strip()}


def _enforce_scopes_roles(
    scopes: list[str], roles: list[str], settings: Settings
) -> None:
    """Require at least one configured scope OR role when either is configured.

    Both settings empty (the default) => no enforcement. Raises HTTP 403 when a
    requirement is configured but the token presents none of the required values.
    """
    required_scopes = _parse_required(settings.ENTRA_REQUIRED_SCOPES)
    required_roles = _parse_required(settings.ENTRA_REQUIRED_ROLES)
    if not required_scopes and not required_roles:
        return

    if required_scopes & set(scopes) or required_roles & set(roles):
        return

    raise HTTPException(
        status_code=403,
        detail="Token does not carry a required scope or role",
    )
