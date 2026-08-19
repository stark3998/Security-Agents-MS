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

        Returns the assistant's reply as a string, or ``""`` on failure so
        callers can use ``result or fallback`` safely.
        """
        if self._chat_client is None:
            return ""

        try:
            from azure.ai.inference.models import (  # type: ignore[import-untyped]
                AssistantMessage,
                SystemMessage,
                UserMessage,
            )
            from azure.ai.projects.aio import AIProjectClient  # type: ignore[import-untyped]
            from azure.identity.aio import DefaultAzureCredential  # type: ignore[import-untyped]

            def _make_msg(m: dict):
                role, content = m["role"], m["content"]
                if role == "system":
                    return SystemMessage(content=content)
                if role == "user":
                    return UserMessage(content=content)
                return AssistantMessage(content=content)

            async with DefaultAzureCredential() as credential:
                async with AIProjectClient(
                    endpoint=self._project_endpoint,
                    credential=credential,
                ) as project_client:
                    chat = project_client.inference.get_chat_completions_client()
                    response = await chat.complete(
                        model=self._model,
                        messages=[_make_msg(m) for m in messages],
                    )
            return response.choices[0].message.content or ""
        except Exception:
            logger.warning("foundry_client.complete() failed; returning empty", exc_info=True)
            return ""
