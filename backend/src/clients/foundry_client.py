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
        # Stored unconditionally so complete() can reference it without AttributeError.
        self._project_endpoint = settings.AZURE_FOUNDRY_PROJECT_ENDPOINT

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

    async def complete(self, messages: list[dict]) -> str:
        """Direct chat completion for tool-level LLM inference (not agent delegation).

        messages: list of {"role": "system"|"user"|"assistant", "content": str}

        Returns the assistant's reply as a string. Returns empty JSON object
        (``"{}"``) when chat_client is None (LOCAL_MODE or unconfigured).
        """
        if self._chat_client is None:
            return "{}"

        from azure.ai.inference.aio import ChatCompletionsClient  # type: ignore[import-untyped]
        from azure.ai.inference.models import ChatRequestMessage  # type: ignore[import-untyped]
        from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]

        endpoint = f"{self._project_endpoint}/openai/deployments/{self._model}"
        async with ChatCompletionsClient(
            endpoint=endpoint,
            credential=DefaultAzureCredential(),
            credential_scopes=["https://ai.azure.com/.default"],
        ) as client:
            response = await client.complete(
                messages=[
                    ChatRequestMessage(role=m["role"], content=m["content"])
                    for m in messages
                ],
            )
        return response.choices[0].message.content or ""
