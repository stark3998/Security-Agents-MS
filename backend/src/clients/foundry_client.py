# src/clients/foundry_client.py
"""Thin wrapper around the Microsoft Agent Framework Foundry chat client."""

import logging

from ..config import Settings

logger = logging.getLogger(__name__)


class FoundryClient:
    """Owns a ``FoundryChatClient`` backed by ``DefaultAzureCredential``.

    Agents are created client-side from this chat client via ``as_agent(...)``;
    there are no server-managed agent resources to provision or delete.

    In ``LOCAL_MODE`` the SDK is never imported / contacted; ``chat_client`` is
    ``None`` and the chat route serves a canned fixture stream instead.
    """

    def __init__(self, settings: Settings) -> None:
        self._model = settings.AZURE_FOUNDRY_MODEL

        if settings.LOCAL_MODE:
            logger.warning("LOCAL MODE ACTIVE — FoundryClient running with no Azure connection")
            self._chat_client = None
            return

        from agent_framework.foundry import FoundryChatClient  # type: ignore[import-untyped]
        from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]

        self._chat_client = FoundryChatClient(
            project_endpoint=settings.AZURE_FOUNDRY_PROJECT_ENDPOINT,
            model=self._model,
            credential=DefaultAzureCredential(),
        )

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def chat_client(self):  # type: ignore[return]
        """Return the underlying ``FoundryChatClient`` (``None`` in LOCAL_MODE)."""
        return self._chat_client

    @property
    def model(self) -> str:
        """Return the model name configured in settings."""
        return self._model
