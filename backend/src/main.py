# src/main.py
"""FastAPI application entry point for the SecOps Multi-Agent Fleet."""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .middleware.security_headers import make_security_headers_middleware

from .agents.registry import AgentRegistry
from .clients.defender_client import DefenderClient
from .clients.factory import ProjectClientFactory
from .clients.foundry_client import FoundryClient
from .clients.graph_client import GraphClient
from .clients.log_analytics_client import LogAnalyticsClient
from .clients.sentinel_client import SentinelClient
from .config import Settings, assert_safe_environment, get_settings
from .persistence.repository import (
    CosmosProjectRepository,
    InMemoryProjectRepository,
    ProjectRepository,
)
from .persistence.secrets import (
    InMemorySecretProvider,
    KeyVaultSecretProvider,
    SecretProvider,
)
from .routers import chat as chat_module
from .routers import projects as projects_module
from .routers.chat import router as chat_router
from .routers.hunt import router as hunt_router
from .routers.projects import router as projects_router
from .tools.ai_runtime_tools import init_ai_runtime_tools
from .tools.correlation_tools import init_correlation_tools
from .tools.graph_tools import init_graph_tools
from .tools.hunt_detection_tools import init_hunt_detection_tools
from .tools.hunt_tools import init_hunt_tools
from .tools.log_analytics_tools import init_log_analytics_tools
from .tools.sentinel_tools import init_sentinel_tools

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Eagerly load settings so startup fails fast on missing env vars
# ---------------------------------------------------------------------------

settings: Settings = get_settings()

# Refuse to start with LOCAL_MODE (auth/RBAC disabled, admin mock user) in a
# deployed environment. Runs before any client/route is constructed.
assert_safe_environment(settings)

# ---------------------------------------------------------------------------
# Client singletons (created before lifespan so they can be injected anywhere)
# ---------------------------------------------------------------------------

foundry_client = FoundryClient(settings)
graph_client = GraphClient(settings)
log_analytics_client = LogAnalyticsClient(settings)
sentinel_client = SentinelClient(settings)
defender_client = DefenderClient(settings)
agent_registry = AgentRegistry(foundry_client, settings)

# ---------------------------------------------------------------------------
# Persistence + per-project client factory
#
# LOCAL_MODE uses fully in-memory providers (no network); real mode uses Cosmos
# DB + Key Vault via managed identity. The factory builds/caches per-project
# client bundles; the module-global clients above remain the *default* used when
# no bundle is active (preserves LOCAL_MODE + the existing tests).
# ---------------------------------------------------------------------------

secret_provider: SecretProvider
repo: ProjectRepository
if settings.LOCAL_MODE:
    secret_provider = InMemorySecretProvider()
    repo = InMemoryProjectRepository(settings)
else:
    secret_provider = KeyVaultSecretProvider(settings.AZURE_KEY_VAULT_URI)
    repo = CosmosProjectRepository(
        settings.AZURE_COSMOS_ENDPOINT,
        settings.AZURE_COSMOS_DATABASE,
        settings.AZURE_COSMOS_CONTAINER,
    )

client_factory = ProjectClientFactory(settings, secret_provider)


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialise tool clients and agents on startup; clean up on shutdown."""
    if settings.LOCAL_MODE:
        logger.warning("LOCAL MODE ACTIVE — authentication disabled")

    if settings.ENABLE_OBSERVABILITY:
        from .agents.observability import configure_observability

        configure_observability()

    init_graph_tools(graph_client)
    init_log_analytics_tools(log_analytics_client)
    init_sentinel_tools(sentinel_client)
    init_ai_runtime_tools(
        log_analytics_client,
        defender_client,
        preview_enabled=settings.AI_RUNTIME_PREVIEW_TABLES_ENABLED,
    )
    init_correlation_tools(
        log_analytics_client,
        defender_client,
        preview_enabled=settings.AI_RUNTIME_PREVIEW_TABLES_ENABLED,
    )
    init_hunt_tools(foundry_client, local_mode=settings.LOCAL_MODE)
    init_hunt_detection_tools(
        log_analytics_client,
        defender_client,
        preview_enabled=settings.AI_RUNTIME_PREVIEW_TABLES_ENABLED,
    )
    await agent_registry.initialize()

    yield

    await agent_registry.cleanup()
    await client_factory.aclose_all()
    await repo.aclose()
    await secret_provider.aclose()
    await log_analytics_client.close()
    await defender_client.close()
    await sentinel_client.close()


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="SecOps Multi-Agent Fleet",
    description="Multi-agent security operations platform powered by Microsoft Foundry AI.",
    version="1.0.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# Global handler for unhandled exceptions (HTTPException already produces a
# correct {"detail": ...} body via FastAPI's built-in handling and is not
# touched here). Without this, an uncaught exception falls through to
# Starlette's default plain-text 500 — no JSON body, nothing for the frontend
# to show. The full exception + traceback is always logged server-side;
# what's echoed back to the client is gated by environment so production
# never leaks internals (e.g. Cosmos resource paths, library stack fragments).
# ---------------------------------------------------------------------------


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a JSON 500 body for any exception not already handled.

    Always logs the full exception with traceback at ERROR level. The response
    body reveals the real exception message/type in LOCAL_MODE or any
    non-production environment (for debugging); in production it returns a
    generic message plus a correlation id so support can locate the matching
    log entry without exposing internals to the client.
    """
    correlation_id = str(uuid.uuid4())
    logger.error(
        "Unhandled exception [%s] on %s %s",
        correlation_id,
        request.method,
        request.url.path,
        exc_info=exc,
    )

    if settings.LOCAL_MODE or settings.ENVIRONMENT != "production":
        detail = f"{type(exc).__name__}: {exc}"
    else:
        detail = f"Internal server error. Reference: {correlation_id}"

    return JSONResponse(
        status_code=500,
        content={
            "detail": detail,
            "error_type": type(exc).__name__,
            "correlation_id": correlation_id,
        },
    )


# ---------------------------------------------------------------------------
# Security headers (unconditional) — CSP, anti-clickjacking, MIME sniffing,
# referrer policy. HSTS is added only outside LOCAL_MODE (localhost is http).
# ---------------------------------------------------------------------------

app.middleware("http")(
    make_security_headers_middleware(local_mode=settings.LOCAL_MODE)
)

# CORS — loosen for local dev; in production only when an explicit allowlist is
# configured (otherwise prod stays locked down — traffic goes via Azure APIM).
if settings.LOCAL_MODE:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
elif settings.CORS_ALLOWED_ORIGINS.strip():
    _origins = [
        o.strip() for o in settings.CORS_ALLOWED_ORIGINS.split(",") if o.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# ---------------------------------------------------------------------------
# Wire dependency overrides so routers use the module-level singletons
# ---------------------------------------------------------------------------

app.dependency_overrides[chat_module.get_registry] = lambda: agent_registry
app.dependency_overrides[chat_module.get_foundry] = lambda: foundry_client
app.dependency_overrides[projects_module.get_repo] = lambda: repo
app.dependency_overrides[projects_module.get_secrets] = lambda: secret_provider
app.dependency_overrides[projects_module.get_factory] = lambda: client_factory

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

app.include_router(chat_router, prefix="/api", tags=["chat"])
app.include_router(hunt_router, prefix="/api", tags=["hunt"])
app.include_router(projects_router, prefix="/api", tags=["projects"])
