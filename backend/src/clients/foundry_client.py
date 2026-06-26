# src/clients/foundry_client.py
"""Thin wrapper around the Azure AI Agents SDK (azure-ai-agents)."""

import logging

from ..config import Settings

logger = logging.getLogger(__name__)


class FoundryClient:
    """Initialises an ``AgentsClient`` backed by ``DefaultAzureCredential``.

    In ``LOCAL_MODE`` the SDK is never imported / contacted; every operation
    on ``self.agents`` will be ``None``, which the rest of the code guards
    against.
    """

    def __init__(self, settings: Settings) -> None:
        self._model = settings.AZURE_FOUNDRY_MODEL

        if settings.LOCAL_MODE:
            logger.warning("LOCAL MODE ACTIVE — FoundryClient running with no Azure connection")
            self._agents = None
            return

        from azure.ai.agents import AgentsClient  # type: ignore[import-untyped]
        from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]

        self._agents: AgentsClient | None = AgentsClient(
            endpoint=settings.AZURE_FOUNDRY_PROJECT_ENDPOINT,
            credential=DefaultAzureCredential(),
        )

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def agents(self):  # type: ignore[return]
        """Return the underlying ``AgentsClient`` (``None`` in LOCAL_MODE)."""
        return self._agents

    @property
    def model(self) -> str:
        """Return the model name configured in settings."""
        return self._model
