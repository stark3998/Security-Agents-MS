# src/middleware/security_headers.py
"""Unconditional security-response-headers middleware.

Attaches a strict Content-Security-Policy plus the usual anti-clickjacking /
MIME-sniffing / referrer hardening headers to *every* response. HSTS is added
only outside LOCAL_MODE (localhost is served over http, where HSTS is invalid).

Registered in :mod:`src.main`; factored out here so the behaviour is unit-testable
without importing the full application in production mode.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import Response

# Headers applied on every response regardless of environment.
BASE_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

# HSTS is only valid over https; applied outside LOCAL_MODE.
HSTS_HEADER = ("Strict-Transport-Security", "max-age=63072000; includeSubDomains")


def make_security_headers_middleware(
    *, local_mode: bool
) -> Callable[[Request, Callable[[Request], Awaitable[Response]]], Awaitable[Response]]:
    """Return an ASGI-http middleware that stamps security headers on responses.

    ``local_mode=False`` additionally emits ``Strict-Transport-Security``.
    """

    async def _middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        for header, value in BASE_SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        if not local_mode:
            response.headers.setdefault(*HSTS_HEADER)
        return response

    return _middleware
