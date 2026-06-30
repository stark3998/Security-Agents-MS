# Architecture

This document describes the internals: how a user message travels from the browser to seven Foundry agents and back as a live SSE stream, how threads and agents are created and destroyed, how JWT validation works, how the multi-signal correlation flow runs, and the design choices that make async and sync code cooperate.

---

## Full Request Lifecycle

A user types "pull alerts for the last 24 hours" and presses Enter.

```
1. Browser
   chatApi.ts: sendChatMessage({ message: "pull alerts..." })
     -> fetch POST /api/chat
        Headers: { Authorization: "Bearer <MSAL token>", Content-Type: "application/json" }
        Body:    { "message": "pull alerts..." }

2. FastAPI: POST /api/chat  (chat.py)
   -> get_current_user dependency
        -> jwt_validator.validate_token(token, settings)
             -> _fetch_jwks(tenant_id) [cached 24 h]
             -> kid lookup -> RSA public key
             -> jwt.decode() with RS256, try v1 then v2 issuer
             -> returns UserContext(upn, oid, tid)
   -> _thread_create(foundry, message)
        [asyncio.to_thread] foundry.agents.threads.create()
        [asyncio.to_thread] foundry.agents.messages.create(role=USER, content=message)
        returns { thread_id }
   -> StreamingResponse(
        stream_agent_run(foundry.agents, thread_id, orchestrator_id),
        media_type="text/event-stream"
      )

3. stream_agent_run() in sse_router.py
   queue = asyncio.Queue()
   asyncio.create_task(asyncio.to_thread(_sync_stream))
     [thread pool]
       with agents_client.runs.stream(thread_id, agent_id) as stream:
         for event_type, event_data, _ in stream:
           app_event = translate(event_type, event_data)  # event_bridge.py
           if app_event:
             loop.call_soon_threadsafe(queue.put_nowait, app_event)
       queue.put_nowait(None)  # sentinel: stream ended
   [async generator]
     while True:
       event = await queue.get()
       if event is None: break
       yield f"event: {event.type}\ndata: {json.dumps(event.payload)}\n\n"
     yield "event: done\ndata: {}\n\n"

4. OrchestratorAgent runs inside Foundry
   -> calls call_triage_agent(task)
        [asyncio.to_thread] _sync_run():
          thread = foundry.agents.threads.create()
          foundry.agents.messages.create(role=USER, content=task)
          foundry.agents.runs.create_and_process(thread_id, triage_agent_id)
          messages = foundry.agents.messages.list(thread_id)
          returns last AGENT message text
   -> calls call_threat_intel_agent(triage_output)
   -> calls call_remediation_agent(confirmed_findings)
   -> calls call_quality_agent(draft_report)
   -> synthesises final Markdown report

5. Events flow back through queue as:
   agent_transfer  -> { from: "OrchestratorAgent", to: "TriageAgent" }
   tool_call       -> { tool: "query_security_alerts", args: {...} }
   tool_result     -> { tool: "query_security_alerts", result_summary: "..." }
   agent_message   -> { text: "<streaming text chunk>" }
   done            -> { response: "<full final Markdown>" }

6. Browser: useSSE.ts ReadableStream reader
   Reads Uint8Array chunks, decodes with TextDecoder
   Splits on "\n\n" to find complete SSE blocks
   Parses "event: ..." and "data: ..." lines
   Dispatches to handleSSEEvent()
   -> agent_transfer: adds WorkflowTrace step
   -> tool_call: adds running trace step
   -> tool_result: marks matching step done
   -> agent_message: appends to streaming assistant message
   -> done: replaces assistant message with final response
```

---

## Sequence Diagram

```
Browser          FastAPI          OrchestratorAgent    TriageAgent      ThreatIntelAgent
  |                  |                   |                  |                  |
  |--POST /api/chat->|                   |                  |                  |
  |                  |--validate JWT     |                  |                  |
  |                  |--create thread    |                  |                  |
  |                  |--StreamingResponse|                  |                  |
  |<--SSE stream-----|                   |                  |                  |
  |                  |--runs.stream()    |                  |                  |
  |                  |                  |--call_triage_agent(task)             |
  |<-agent_transfer--|                   |                  |                  |
  |                  |                  |                  |--get_signin_logs  |
  |<-tool_call-------|                   |                  |                  |
  |                  |                  |                  |--query_alerts     |
  |<-tool_result-----|                   |                  |                  |
  |                  |                  |<-returns findings-|                  |
  |                  |                  |--call_threat_intel_agent(findings)   |
  |<-agent_transfer--|                   |                  |                  |
  |                  |                  |                  |                  |--get_risky_users
  |<-tool_call-------|                   |                  |                  |
  |                  |                  |                  |                  |--list_incidents
  |<-tool_result-----|                   |                  |                  |
  |                  |                  |<-returns enriched-|------------------|
  |                  |                  |--call_remediation_agent(enriched)
  |                  |                  |--call_quality_agent(draft)
  |<-agent_message---|                  |  (streaming text chunks)
  |<-done------------|                  |  (final Markdown)
```

---

## SSE Bridge: Synchronous SDK to Async Generator

The `azure-ai-agents` SDK's `runs.stream()` is a synchronous context manager that yields `(event_type, event_data, raw)` tuples. FastAPI's `StreamingResponse` expects an async generator. These two models cannot be directly composed.

The bridge in `src/streaming/sse_router.py` solves this with an `asyncio.Queue`:

```python
loop = asyncio.get_event_loop()
queue: asyncio.Queue[AppSSEEvent | None] = asyncio.Queue()

def _sync_stream() -> None:
    try:
        with agents_client.runs.stream(thread_id=thread_id, agent_id=orchestrator_id) as stream:
            for event_type, event_data, _ in stream:
                app_event = translate(event_type, event_data)
                if app_event:
                    loop.call_soon_threadsafe(queue.put_nowait, app_event)
    except Exception as exc:
        logger.error("Stream error: %s", exc, exc_info=True)
    finally:
        loop.call_soon_threadsafe(queue.put_nowait, None)  # termination sentinel

asyncio.create_task(asyncio.to_thread(_sync_stream))

while True:
    event = await queue.get()
    if event is None:
        break
    yield f"event: {event.type}\ndata: {json.dumps(event.payload)}\n\n"
```

Key points:
- `asyncio.to_thread` runs `_sync_stream` in the default thread pool executor, not on the event loop thread.
- `loop.call_soon_threadsafe` is the only safe way to schedule work on the event loop from a different thread. A direct `queue.put_nowait()` from the thread would be a data race.
- The `None` sentinel signals end-of-stream so the async generator terminates cleanly even if the SDK stream ends without error.
- The `asyncio.Queue` is unbounded; the producer (thread) can run ahead of the consumer (HTTP client) without blocking.

The same pattern applies to `SentinelClient._get_token()`: `DefaultAzureCredential.get_token()` is synchronous, so it is also wrapped with `asyncio.to_thread`.

---

## Event Bridge: SDK Events to App Events

`src/streaming/event_bridge.py` maps `AgentStreamEvent` values to five application-level events:

| SDK Event | App SSE Event | Trigger |
|---|---|---|
| `THREAD_RUN_STEP_CREATED` (routing tool call) | `agent_transfer` | Tool name contains "agent" (e.g. `call_triage_agent`) |
| `THREAD_RUN_STEP_CREATED` (data tool call) | `tool_call` | Tool name does not contain "agent" |
| `THREAD_RUN_STEP_COMPLETED` | `tool_result` | Step completed with tool output |
| `THREAD_MESSAGE_DELTA` | `agent_message` | Partial text delta from streaming message |
| `THREAD_MESSAGE_COMPLETED` | `done` | Final complete message text |

The bridge classifies routing vs. data tool calls by checking whether the function name contains the substring `"agent"`. This works because routing tools are named `call_triage_agent`, `call_ai_runtime_agent`, `call_correlation_agent`, `call_threat_intel_agent`, etc., while data tools are named `safe_query_signin_logs`, `detect_prompt_injection`, `correlate_threat_intel_ip`, etc. The new v2 detection tools (`detect_*`, `correlate_*`) do not contain `"agent"`, so they correctly surface as `tool_call` / `tool_result` events, not transfers.

---

## Correlation Flow

The v2 multi-signal correlation and AI-runtime detection runs as a sub-flow inside the same SSE pipeline. The Orchestrator routes to the AIRuntimeAgent and/or CorrelationAgent, which run deterministic rule tools instead of free-form queries.

```
OrchestratorAgent
  -> call_ai_runtime_agent(task)      [AI-runtime threats]
       AIRuntimeAgent runs detect_* rule-tools (AITD-001/002/003/005/006)
  -> call_correlation_agent(task)     [cross-signal fusion]
       CorrelationAgent runs correlate_* rule-tools (AITD-004/007/008/009)

Each rule-tool (in ai_runtime_tools.py / correlation_tools.py):
  1. Builds a hardcoded SINGLE-TABLE KQL template per signal arm
       AppGenAIContent | where ... | project ... | limit 200
       AzureDiagnostics | where ... | project ... | limit 200
       SigninLogs       | where ... | project ... | limit 200
       (+ Defender XDR Advanced Hunting calls via DefenderClient)
  2. Runs each arm independently (LogAnalyticsClient.query / DefenderClient)
  3. Correlates, counts, and thresholds in PYTHON
       - join on user / IP / entity / SHA-256 prompt hash
       - compare against the rule threshold and window
  4. Emits one or more CorrelationFinding -> format_findings() Markdown
```

Why correlate in Python rather than in KQL:

- Single-table templates keep the KQL guard model simple — no `join` / `union` across agent-supplied input (see [security.md](security.md)).
- The same correlation logic runs identically in `LOCAL_MODE` (table-aware fixtures) and against a real workspace.
- Per-arm independence is what makes graceful degradation possible.

### Preview-table degradation

Some signal arms read projected/preview tables (`ASimAgentEventLogs`, `AADAgentRiskEvents`) that are not yet GA. Each rule tool probes availability before querying:

```python
async def _preview_rows(table, kql, hours_back):
    if not _preview_enabled:            # AI_RUNTIME_PREVIEW_TABLES_ENABLED
        return [], False
    if not await _la_client.table_exists(table):
        return [], False
    return await _query(kql, hours_back), True
```

When `available` is `False`, the rule tool skips that arm, sets `CorrelationFinding.degraded = True`, caps confidence at Medium (`_confidence()`), and appends a human-readable caveat to `data_caveats`. The detection still fires on its GA arms if the threshold is met. See [detections.md](detections.md) for the per-rule degradation contract.

---

## Agent Creation Lifecycle

Agents are created at FastAPI startup and deleted at shutdown. They are not re-created per request.

```
Process start
  -> src/main.py module-level code runs
     foundry_client = FoundryClient(settings)
     agent_registry = AgentRegistry(foundry_client, settings)

  -> lifespan() async context manager
     init_graph_tools(graph_client)
     init_log_analytics_tools(log_analytics_client)
     init_sentinel_tools(sentinel_client)
     init_ai_runtime_tools(log_analytics_client, defender_client, preview_enabled)
     init_correlation_tools(log_analytics_client, defender_client, preview_enabled)
     await agent_registry.initialize()

       -> _create_agent("triage", triage_tools)
            asyncio.to_thread(foundry.agents.create_agent,
              model="gpt-4o",
              name="Triage-Agent",
              instructions=load_prompt("triage"),   # reads src/prompts/triage.md
              tools=[FunctionTool(functions=triage_tools)]
            )
            _agent_ids["triage"] = agent.id

       -> _create_agent("threat_intel", threat_intel_tools)
       -> _create_agent("correlation", correlation_tools)
       -> _create_agent("ai_runtime", ai_runtime_tools)
       -> _create_agent("remediation", [])
       -> _create_agent("quality", [])

       -> _build_routing_tools(triage_id, threat_id, correlation_id,
                               ai_runtime_id, remediation_id, quality_id)
            # Returns 6 closures that capture the agent IDs
            # The closures are the Orchestrator's registered tools

       -> _create_agent("orchestrator", routing_tools)
            # Orchestrator is created last so it has the IDs of the sub-agents

     yield  # app is running; each request uses get_id("orchestrator")

  -> lifespan exit
     await agent_registry.cleanup()
       for name, agent_id in _agent_ids.items():
         asyncio.to_thread(foundry.agents.delete_agent, agent_id)
     await log_analytics_client.close()
```

The Orchestrator's routing tools are closures over `triage_id`, `threat_id`, `correlation_id`, `ai_runtime_id`, etc. These IDs are assigned at startup and remain stable for the process lifetime. Each sub-agent call creates a new, short-lived Foundry thread; threads are not deleted because v1 has no thread cleanup policy.

---

## FastAPI Dependency Injection

All singletons are created at module level in `src/main.py` (before the lifespan function), not inside the lifespan generator. This allows them to be referenced in `dependency_overrides` before the app starts accepting requests.

```python
# main.py — module level
foundry_client = FoundryClient(settings)
agent_registry = AgentRegistry(foundry_client, settings)

# Wire dependency overrides
app.dependency_overrides[chat_module.get_registry] = lambda: agent_registry
app.dependency_overrides[chat_module.get_foundry]  = lambda: foundry_client
```

`chat.py` defines stub functions `get_registry()` and `get_foundry()` that raise `NotImplementedError`. These stubs are only needed so the router's `Depends()` annotations have something to reference at import time. The overrides replace them before the first request.

This pattern keeps `chat.py` import-safe (no Azure SDK imports at the router level) and makes test injection straightforward — tests override the same stub functions with mocks.

---

## JWT Validation Flow

Every request to `POST /api/chat` goes through `get_current_user` in `src/auth/dependencies.py`, which calls `validate_token` in `src/auth/jwt_validator.py`.

```
1. jwt.get_unverified_header(token)
     -> extracts "kid" (key ID) without verifying signature

2. _fetch_jwks(tenant_id)
     -> GET https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys
     -> in-process cache; TTL = 24 hours
     -> on cache miss or expired: re-fetches and updates cache

3. Find matching JWK by kid
     -> if not found: clear cache, fetch once more (handles key rotation)
     -> if still not found: HTTP 401 "No matching signing key found"

4. _jwk_to_public_key(jwk)
     -> decodes base64url "n" and "e" values from the JWK
     -> constructs RSAPublicNumbers(e, n).public_key()
     -> returns a cryptography RSAPublicKey object

5. jwt.decode() — tried twice, once per issuer
     First attempt:  issuer = "https://sts.windows.net/{tenant_id}/"
     Second attempt: issuer = "https://login.microsoftonline.com/{tenant_id}/v2.0"
     -> InvalidIssuerError on wrong issuer format -> try the other
     -> Any other PyJWTError -> raise HTTP 401 immediately
     -> audience validated against settings.ENTRA_AUDIENCE

6. Extract claims
     upn: payload["upn"] or payload["preferred_username"] or payload["email"]
     oid: payload["oid"]   (required — missing oid raises HTTP 401)
     tid: payload["tid"]
     -> returns UserContext(upn, oid, tid)
```

The dual-issuer check exists because Entra ID tokens can come from v1 or v2 token endpoints. V1 tokens (issued by `sts.windows.net`) are common when the frontend requests scopes on a v1-registered backend API. V2 tokens (issued by `login.microsoftonline.com/.../v2.0`) are the default for MSAL v3+. Both are RS256-signed with the same JWKS endpoint, so only the issuer claim differs.

Key rotation is handled by treating a kid-miss as a cache invalidation signal and re-fetching the JWKS exactly once. This covers the case where Microsoft rotates signing keys and the 24-hour cache holds a stale key set.

---

## CORS Policy

CORS middleware is only added in `LOCAL_MODE`:

```python
if settings.LOCAL_MODE:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
```

In `LOCAL_MODE` the frontend (Vite dev server, port 5173) and backend (Uvicorn, port 8000) run on different ports, so the browser enforces CORS. The permissive policy is safe because `LOCAL_MODE` skips auth entirely — there are no real credentials to protect.

In production, the frontend is served from the same Container App or behind Azure API Management, which handles CORS at the gateway level. Adding CORS middleware to FastAPI in production would be redundant and could create a broader attack surface than intended.

---

## Thread Lifecycle

Each `POST /api/chat` request creates a new Foundry thread:

1. `_thread_create()` in `chat.py` calls `foundry.agents.threads.create()` and posts the user message to that thread.
2. `stream_agent_run()` calls `agents_client.runs.stream(thread_id, orchestrator_id)`.
3. Inside the Orchestrator's run, each sub-agent call (`call_triage_agent`, etc.) in `_run_sub_agent()` creates another new thread dedicated to that sub-agent.

There is no thread reuse or persistence in v1. Each request is stateless from the Foundry thread perspective. If conversation history is needed in a future version, the `thread_id` from the first request would need to be stored client-side and sent back in subsequent requests via the `ChatRequest.thread_id` field (currently optional and unused server-side).
