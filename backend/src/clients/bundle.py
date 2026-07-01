# src/clients/bundle.py
"""Per-project client bundle.

Holds the data clients a single project's fleet run uses. The Foundry/agents
client stays **shared** (one endpoint, one set of agents) and is deliberately not
part of the bundle — only the data clients are per-project.

A bundle is built by :class:`clients.factory.ProjectClientFactory`, carried on the
request-scoped ContextVar (:mod:`clients.context`), and read by the data tools via
their ``_resolve_*`` helpers.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from .app_insights_client import AppInsightsClient
from .defender_client import DefenderClient
from .graph_client import GraphClient
from .log_analytics_client import LogAnalyticsClient
from .sentinel_client import SentinelClient

logger = logging.getLogger(__name__)


@dataclass
class ProjectClientBundle:
    """The per-project data clients used by the shared agent fleet.

    Any client may be ``None`` when the project has no (enabled, primary) data
    source of that connector type; the tool resolvers fall back to the module
    globals in that case.
    """

    log_analytics: LogAnalyticsClient | None = None
    app_insights: AppInsightsClient | None = None
    sentinel: SentinelClient | None = None
    defender: DefenderClient | None = None
    graph: GraphClient | None = None
    preview_enabled: bool = True

    async def aclose(self) -> None:
        """Close every client that owns an HTTP connection (idempotent)."""
        for client in (
            self.log_analytics,
            self.app_insights,
            self.sentinel,
            self.defender,
        ):
            if client is None:
                continue
            close = getattr(client, "close", None)
            if close is None:
                continue
            try:
                await close()
            except Exception as exc:  # noqa: BLE001 - best-effort cleanup
                logger.warning("Error closing bundle client %s: %s", type(client).__name__, exc)
