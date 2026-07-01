# src/clients/context.py
"""Per-request project client bundle carried on a ``contextvars.ContextVar``.

This module is intentionally **dependency-free** (it does not import
:mod:`bundle`) so the data tools can read the current bundle without creating an
import cycle. The ContextVar is set once per chat request in
``streaming.sse_router.stream_agent_run`` and reset in its ``finally`` block; it
propagates *downward* into every ``asyncio.to_thread`` / ``asyncio.create_task``
worker (which snapshot the context), so the shared fleet resolves *this
request's* per-project clients with no cross-request bleed.

When no bundle is set (every current test + LOCAL_MODE with the module-global
clients), :func:`current_bundle` returns ``None`` and callers fall back to the
existing module-level singletons — behaviour is byte-identical.
"""

from __future__ import annotations

from contextvars import ContextVar, Token
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # avoid an import cycle at runtime
    from .bundle import ProjectClientBundle

_current_bundle: ContextVar["ProjectClientBundle | None"] = ContextVar(
    "project_client_bundle", default=None
)


def set_bundle(bundle: "ProjectClientBundle | None") -> Token:
    """Set the active bundle for the current context; return a reset token."""
    return _current_bundle.set(bundle)


def reset_bundle(token: Token) -> None:
    """Restore the previous bundle using the token from :func:`set_bundle`."""
    _current_bundle.reset(token)


def current_bundle() -> "ProjectClientBundle | None":
    """Return the bundle active in the current context, or ``None``."""
    return _current_bundle.get()
