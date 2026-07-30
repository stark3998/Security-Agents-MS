# src/agents/memory.py
"""Per-entity incident memory via an Agent Framework ContextProvider.

A ``ContextProvider`` participates in an agent's run lifecycle: ``before_run``
can inject prior context (recalled incident notes for the entities under
investigation) and ``after_run`` can persist new observations. The store here is
in-memory for the showcase; a production build swaps it for the Cosmos-backed
``CosmosHistoryProvider`` / a Cosmos container.
"""

from __future__ import annotations

import logging
from typing import Any

from agent_framework import ContextProvider

logger = logging.getLogger(__name__)


class IncidentMemoryStore:
    """A tiny per-entity note store (entity → list of dated notes)."""

    def __init__(self) -> None:
        self._notes: dict[str, list[str]] = {}

    def remember(self, entity: str, note: str) -> None:
        self._notes.setdefault(entity, []).append(note)

    def recall(self, entity: str) -> list[str]:
        return list(self._notes.get(entity, []))

    def recall_many(self, entities: list[str]) -> dict[str, list[str]]:
        return {e: self.recall(e) for e in entities if self.recall(e)}


class IncidentMemoryProvider(ContextProvider):
    """Recall prior notes for *entity* before a run and persist new ones after.

    Recalled notes are placed on the run ``state`` under
    ``recalled_incident_notes`` so downstream code / tools can surface them.
    """

    def __init__(self, store: IncidentMemoryStore, entity: str) -> None:
        self._store = store
        self._entity = entity

    async def before_run(self, *, agent: Any, session: Any, context: Any, state: dict[str, Any]) -> None:
        notes = self._store.recall(self._entity)
        if notes:
            state["recalled_incident_notes"] = notes
            logger.info("recalled %d prior note(s) for %s", len(notes), self._entity)

    async def after_run(self, *, agent: Any, session: Any, context: Any, state: dict[str, Any]) -> None:
        result = getattr(context, "result", None)
        text = getattr(result, "text", None)
        if text:
            self._store.remember(self._entity, str(text))
