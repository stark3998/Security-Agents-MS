# Architecture

This document describes the internals: how a user message travels from the browser through the **Microsoft Agent Framework** fleet and back as a live SSE stream, how agents are created client-side from a `FoundryChatClient`, how JWT validation works, how the multi-signal correlation flow runs, and how async streaming works end to end.

> The fleet runs on the Microsoft Agent Framework (`agent-framework-*`). For a
> capability-by-capability reference (agents, tools, orchestrations, workflows,
> MCP, A2A, middleware, memory, HITL/checkpointing, observability, evaluation,
> DevUI, hosting) see [agent-framework/README.md](agent-framework/README.md).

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
   -> resolve project + per-project client bundle (factory.get_bundle)
   -> StreamingResponse(
        stream_agent_run(registry.get_agent("orchestrator"), message, bundle=bundle),
        media_type="text/event-stream"
      )

3. stream_agent_run() in sse_router.py  (async-native)
   token = set_bundle(bundle)              # request-scoped data routing (ContextVar)
   pending = {}; full_text = []
   async for update in orchestrator_agent.run(message, stream=True):
     for event in translate_update(update, pending):   # event_bridge.py
       if event.type == "agent_message": full_text.append(event.payload["text"])
       yield f"event: {event.type}\ndata: {json.dumps(event.payload)}\n\n"
   yield f"event: done\ndata: {json.dumps({'response': ''.join(full_text)})}\n\n"

4. OrchestratorAgent runs inside the Agent Framework
   -> delegates to specialists exposed via as_tool()
        call_triage_agent(task) / call_threat_intel_agent(task) / call_correlation_agent(task) / ...
   -> or fans out via an orchestration tool
        run_parallel_investigation  = ConcurrentBuilder (Triage+AIRuntime+Correlation+ThreatIntel)
        run_investigation_pipeline  = SequentialBuilder (Triage -> ThreatIntel -> Quality)
        run_alert_handoff           = HandoffBuilder
        run_severity_debate         = GroupChatBuilder
        run_threat_hunt             = MagenticBuilder
   -> calls call_quality_agent(draft_report)
   -> synthesises final Markdown report

5. Events flow back to the client as:
   agent_transfer    -> { from: "OrchestratorAgent", to: "TriageAgent" }
   tool_call         -> { tool: "query_security_alerts", args: {...} }
   tool_result       -> { tool: "query_security_alerts", result_summary: "..." }
   approval_required -> { tool: "isolate_device", args: {...} }   # approval-gated tools only
   agent_message     -> { text: "<streaming text chunk>" }
   done              -> { response: "<full final Markdown>" }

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
  |                  |--resolve project + bundle            |                  |
  |                  |--StreamingResponse|                  |                  |
  |<--SSE stream-----|                   |                  |                  |
  |                  |--orchestrator.run(stream=True)       |                  |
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

## SSE Streaming: Async-Native

The Agent Framework is async-native: `agent.run(message, stream=True)` returns an
async iterable of `AgentResponseUpdate` objects. `src/streaming/sse_router.py`
iterates it directly and translates each update to SSE — no thread bridge or
queue is needed (unlike the previous `azure-ai-agents` SDK, whose synchronous
`runs.stream()` had to be marshalled across a thread pool).

```python
token = set_bundle(bundle)            # request-scoped data routing (set first)
try:
    pending: dict[str, str] = {}      # call_id -> tool name (for result labelling)
    full_text: list[str] = []
    async for update in orchestrator_agent.run(user_message, stream=True):
        for event in translate_update(update, pending):
            if event.type == "agent_message":
                full_text.append(event.payload["text"])
            yield f"event: {event.type}\ndata: {json.dumps(event.payload)}\n\n"
    yield f"event: done\ndata: {json.dumps({'response': ''.join(full_text)})}\n\n"
finally:
    reset_bundle(token)
```

Key points:
- The run is fully async — no `asyncio.Queue`, no `call_soon_threadsafe`, no
  termination sentinel. The `async for` ends when the run completes.
- The per-project client bundle is set on a `ContextVar` **before** the run
  starts (so any tool tasks the run spawns inherit it) and reset in `finally`.
- The `done` event carries the concatenation of the streamed `agent_message`
  chunks, so a client that accumulates deltas ends up with the same text.
- `SentinelClient._get_token()` still wraps the synchronous
  `DefaultAzureCredential.get_token()` with `asyncio.to_thread`.

---

## Event Bridge: Framework Content to App Events

`src/streaming/event_bridge.py` translates the `Content` items inside each
`AgentResponseUpdate` into application-level SSE events. `Content` is a single
unified type discriminated by `.type`:

| Content `.type` | App SSE Event | Rule |
|---|---|---|
| `function_call` (name contains "agent") | `agent_transfer` | routing tools are named `call_*_agent` |
| `function_call` (approval-gated tool) | `approval_required` | name in `disable_user_account`/`isolate_device`/`revoke_sessions` |
| `function_call` (other) | `tool_call` | any other tool |
| `function_result` | `tool_result` | labelled via `pending[call_id]` (delegation results are suppressed) |
| `text` | `agent_message` | streamed report text |
| (stream end) | `done` | accumulated report text |

A `function_result` carries only a `call_id`, so `translate_update` keeps a
`pending` map of `call_id -> tool name` populated from the matching
`function_call`, and uses it to label the result. Results of sub-agent
delegations (tool name contains "agent") are suppressed because the sub-agent's
own text already streamed as `agent_message`.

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

Agents are built **client-side** from a single `FoundryChatClient` at FastAPI
startup via `client.as_agent(...)`. There are no server-managed agent resources
to provision or delete (unlike the previous `azure-ai-agents` model).

```
Process start
  -> src/main.py module-level code runs
     foundry_client = FoundryClient(settings)   # wraps FoundryChatClient (None in LOCAL_MODE)
     agent_registry = AgentRegistry(foundry_client, settings)

  -> lifespan() async context manager
     (optional) configure_observability()        # when ENABLE_OBSERVABILITY
     init_graph_tools(...) / init_log_analytics_tools(...) / init_sentinel_tools(...)
     init_ai_runtime_tools(...) / init_correlation_tools(...)
     await agent_registry.initialize()

       client = foundry_client.chat_client
       triage       = client.as_agent(name="TriageAgent", instructions=load_prompt("triage"),
                                       tools=[...], require_per_service_call_history_persistence=True)
       threat_intel = client.as_agent(name="ThreatIntelAgent", ...)   # + optional MCP threat-intel tool
       correlation  = client.as_agent(name="CorrelationAgent", ...)
       ai_runtime   = client.as_agent(name="AIRuntimeAgent", ...)
       remediation  = client.as_agent(name="RemediationAgent", tools=[])  # or approval-gated (flag)
       quality      = client.as_agent(name="QualityAgent", tools=[])
       manager      = client.as_agent(name="ManagerAgent", ...)          # GroupChat/Magentic manager

       orchestrator_tools = _build_orchestrator_tools(triage, threat_intel, correlation,
                                                      ai_runtime, remediation, quality, manager)
         # 6 specialists via .as_tool(name="call_*_agent") + 5 orchestration closures
         # + optional remote-SOC A2A delegation tool (flag)
       orchestrator = client.as_agent(name="OrchestratorAgent", instructions=load_prompt("orchestrator"),
                                      tools=orchestrator_tools,
                                      middleware=[AuditLoggingMiddleware(), SecurityGuardMiddleware()])

     yield  # app is running; each request uses registry.get_agent("orchestrator")

  -> lifespan exit
     await agent_registry.cleanup()   # clears the in-process agent map; nothing to delete server-side
```

In `LOCAL_MODE` no agents are built — the chat route serves a canned fixture
stream instead (see `src/streaming/fixtures.py`).

---

## Conversation State

Each `POST /api/chat` request runs the orchestrator once via
`orchestrator_agent.run(message, stream=True)`; the run is stateless from the
server's perspective. Specialist delegations (`as_tool`) and orchestrations run
in-process within that single async run — there are no Foundry threads to create
or clean up. If conversation history is needed in a future version, wrap the run
in an `AgentSession` (or a Cosmos-backed history/context provider — see
[agent-framework/06-memory-and-context.md](agent-framework/06-memory-and-context.md))
and thread the session through subsequent requests via the optional
`ChatRequest.thread_id` field.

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

## Threat Hunt Flow

The Threat Hunt Panel uses a **separate SSE endpoint** (`POST /api/hunt/start`) that
is independent of the Agent Framework chat flow. It is served by
`backend/src/routers/hunt.py` and driven by `HuntRunner` in
`backend/src/services/hunt_runner.py`.

```
Browser (ThreatHuntPanel.tsx)
  |
  |  POST /api/hunt/start  { "objective": "..." }
  |  <-- text/event-stream SSE: typed JSON events (hunt_start / hypothesis_generated /
  |      tool_called / tool_result / tool_error / hypothesis_evaluated / ioc_discovered /
  |      hunt_concluded / error)
  v
FastAPI: POST /api/hunt/start  (hunt.py)
  -> HuntRunner().run(objective)        # async generator — up to 5 iterations
       iteration:
         1. generate_hypothesis(objective, history_json)
              -> FoundryClient.complete() [or LOCAL_MODE fixture]
              -> { hypothesis, signals_to_query: [tool_name, ...], rationale }
         2. for tool_name in signals_to_query:
              -> TOOL_REGISTRY[tool_name]()
                   LogAnalyticsClient.query(kql, timespan)   [same client as other agents]
                   DefenderClient (for correlation tools)
              -> _parse_tool_result(markdown) -> (finding_count, severity)
              -> yield tool_called, tool_result (or tool_error) events
         3. evaluate_hypothesis(hypothesis, combined_evidence)
              -> FoundryClient.complete() [or LOCAL_MODE fixture]
              -> { verdict, confidence, pivot_to, summary }
         4. extract IOCs from evidence text (IP regex, email regex, model name regex)
            -> yield ioc_discovered events
         5. if verdict confirmed or pivot_to: adjust objective or break
       conclude_hunt(session_json)
              -> FoundryClient.complete() [or LOCAL_MODE fixture]
              -> Markdown report
       yield hunt_concluded
```

**Key design differences from the chat/agent flow:**

- No Agent Framework — `HuntRunner` calls tool functions directly with no LLM tool-use scaffolding.
- The LLM is used only for reasoning (hypothesis generation, evidence evaluation, report generation), not for tool dispatch. `signals_to_query` is resolved against a static `TOOL_REGISTRY` dict.
- Works fully in `LOCAL_MODE` — `generate_hypothesis`, `evaluate_hypothesis`, and `conclude_hunt` all have canned fixtures; detection tools use the same table-aware Log Analytics fixtures as other tools.
- The frontend (`ThreatHuntPanel.tsx`) manages its own SSE stream and renders each event in real time without sharing state with the chat panel.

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
