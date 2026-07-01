# src/main.py
"""FastAPI application entry point for the SecOps Multi-Agent Fleet."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .agents.registry import AgentRegistry
from .clients.defender_client import DefenderClient
from .clients.foundry_client import FoundryClient
from .clients.graph_client import GraphClient
from .clients.log_analytics_client import LogAnalyticsClient
from .clients.sentinel_client import SentinelClient
from .config import Settings, get_settings
from .routers import chat as chat_module
from .routers.chat import router as chat_router
from .tools.ai_runtime_tools import init_ai_runtime_tools
from .tools.correlation_tools import init_correlation_tools
from .tools.graph_tools import init_graph_tools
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
# Lifespan
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialise tool clients and agents on startup; clean up on shutdown."""
    if settings.LOCAL_MODE:
        logger.warning("LOCAL MODE ACTIVE — authentication disabled")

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
    await agent_registry.initialize()

    yield

    await agent_registry.cleanup()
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

# CORS — only loosen in LOCAL_MODE; production traffic goes through Azure API Management
if settings.LOCAL_MODE:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

# ---------------------------------------------------------------------------
# Wire dependency overrides so routers use the module-level singletons
# ---------------------------------------------------------------------------

app.dependency_overrides[chat_module.get_registry] = lambda: agent_registry
app.dependency_overrides[chat_module.get_foundry] = lambda: foundry_client

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

app.include_router(chat_router, prefix="/api", tags=["chat"])
