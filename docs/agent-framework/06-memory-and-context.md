# 06 — Memory & Context Providers

## What it is

A **ContextProvider** participates in an agent's run lifecycle:

- `before_run(*, agent, session, context, state)` — inject prior context (recalled
  notes, retrieved documents) before the model sees the request.
- `after_run(*, agent, session, context, state)` — persist observations from the
  run (the result text, extracted entities).

Multi-turn history is a related but separate concern handled by `AgentSession`
and `HistoryProvider` implementations (in-memory, file, or Cosmos-backed).

## When to use it

- **Investigation memory** — recall what the fleet already knows about an entity
  (user, IP, device) so repeat investigations build on prior findings.
- **RAG** — inject retrieved threat-intel documents before the run.
- **Cross-session continuity** — carry state across separate chats about the same
  incident.

## When not to

- Don't stuff large histories into every run — it inflates tokens and latency.
  Recall selectively (by entity) and summarize.
- Don't use a ContextProvider for one-shot data a tool can fetch on demand.

## Advantages

- Clean separation: retrieval/persistence lives outside the agent's instructions.
- Swappable backends — in-memory for dev, `CosmosHistoryProvider` for production.
- Per-entity scoping keeps recalled context relevant and small.

## Disadvantages

- You own relevance: naive recall can inject stale or noisy context.
- Persistence adds a write on every run; batch or gate it for cost.

## How the framework does it

```python
from agent_framework import ContextProvider

class IncidentMemoryProvider(ContextProvider):
    def __init__(self, store, entity):
        self._store, self._entity = store, entity

    async def before_run(self, *, agent, session, context, state):
        notes = self._store.recall(self._entity)
        if notes:
            state["recalled_incident_notes"] = notes

    async def after_run(self, *, agent, session, context, state):
        if (text := getattr(context.result, "text", None)):
            self._store.remember(self._entity, text)

agent = client.as_agent(name="TriageAgent", instructions=...,
                        context_providers=[IncidentMemoryProvider(store, entity="alice@contoso.com")])
```

## How our fleet uses it

[memory.py](../../backend/src/agents/memory.py) ships:

- `IncidentMemoryStore` — a per-entity note store (`remember` / `recall` /
  `recall_many`), fully unit-tested.
- `IncidentMemoryProvider(ContextProvider)` — recalls an entity's prior notes into
  the run `state` (`recalled_incident_notes`) in `before_run`, and persists the
  run's result back to the store in `after_run`.

For production, swap `IncidentMemoryStore` for a Cosmos container or the
framework's `CosmosHistoryProvider` (`agent-framework-azure-cosmos`) — the
provider contract is unchanged. Coverage:
[test_middleware_memory.py](../../backend/tests/test_middleware_memory.py).
