# src/auth/dependencies.py
"""FastAPI dependency that resolves the current authenticated user."""

import logging

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from ..config import Settings, get_settings
from .jwt_validator import UserContext, validate_token

logger = logging.getLogger(__name__)

_bearer_scheme = HTTPBearer(auto_error=False)

# Mock identity used when LOCAL_MODE is enabled. Granted the ``admin`` role so
# local dev can manage every project; ``oid`` stays stable across the app.
_MOCK_USER = UserContext(
    upn="dev-user@contoso.com",
    oid="00000000-0000-0000-0000-000000000001",
    tid="00000000-0000-0000-0000-000000000000",
    roles=["admin"],
    scopes=[],
)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> UserContext:
    """Return the authenticated user or raise HTTP 401.

    In ``LOCAL_MODE`` the Bearer token is ignored and a hard-coded mock user is
    returned so the application works without Azure credentials during local
    development.
    """
    if settings.LOCAL_MODE:
        return _MOCK_USER

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authorization header missing",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return await validate_token(credentials.credentials, settings)
