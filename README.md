# Microsoft SecOps Multi-Agent Fleet

A purpose-built Microsoft security agentic solution running entirely on Azure. An Orchestrator agent receives natural-language investigation requests, delegates to specialist sub-agents, and streams the live execution trace to a React UI — powered by Azure AI Foundry Agent Service, Microsoft Graph API, Azure Log Analytics, and Microsoft Sentinel.

The system supports four detection scenarios out of the box — Impossible Travel, Brute Force, MFA Fatigue, and Suspicious Admin Actions — and can be extended with additional agents and data sources. Every remediation recommendation is read-only and explicitly marked "REQUIRES HUMAN APPROVAL." No action is ever taken against a live environment automatically.

---

## Architecture Overview

```
Browser (React + Vite)
  |
  |  POST /api/chat  (Bearer token via fetch + ReadableStream)
  |  <-- text/event-stream SSE: agent_transfer / tool_call / tool_result / agent_message / done
  v
FastAPI backend  (Python 3.12, async)
  |
  +-- AgentRegistry (startup: creates all 5 Foundry agents)
  |
  +-- OrchestratorAgent  <-- receives user request
  |     |
  |     +-- call_triage_agent() --------> TriageAgent
  |     |                                   | get_signin_logs_for_range
  |     |                                   | safe_query_signin_logs
  |     |                                   | query_security_alerts
  |     |                                   | query_mfa_events
  |     |                                   | get_privilege_audit_logs
  |     |                                   |
  |     |                              [Microsoft Graph API]
  |     |                              [Azure Log Analytics]
  |     |
  |     +-- call_threat_intel_agent() --> ThreatIntelAgent
  |     |                                   | get_risky_users_summary
  |     |                                   | get_threat_intel_indicators
  |     |                                   | list_open_incidents
  |     |                                   |
  |     |                              [Microsoft Graph (Identity Protection)]
  |     |                              [Microsoft Sentinel REST API]
  |     |
  |     +-- call_remediation_agent() --> RemediationAgent
  |     |                                   (no tools — pure reasoning)
  |     |
  |     +-- call_quality_agent() -------> QualityAgent
  |                                        (no tools — pure reasoning)
  |
  +-- SSE bridge (asyncio.Queue + asyncio.to_thread)
       Translates sync azure-ai-agents stream() to async SSE generator
```

```
Frontend layout (3-column)
+--------------------+---------------------------+----------------------+
|  Date-Specific     |                           |  Active Tracker      |
|  Searches          |   Chat Panel              |                      |
|                    |   (react-markdown + GFM   |  Artifact Type       |
|  Targeted          |    tables for findings)   |  [Alert / Case / IP] |
|  Investigations    |                           |                      |
|                    |   User msgs right-aligned |  ID / Value          |
|  Agent Workflow    |   Agent msgs left-aligned |                      |
|  Trace (live SSE)  |   Agent msgs left-aligned |  [Add to Tracker]    |
|                    |                           |                      |
|  [Clear]           |   [Input — disabled       |  Pinned items        |
|                    |    while streaming]       |  (click to hunt)     |
+--------------------+---------------------------+----------------------+
```

---

## Agent Fleet

| Agent             | Purpose                                                                 | Registered Tools                                                                                                                         | Output                                                                                  |
| ----------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| OrchestratorAgent | Receives user requests; routes to specialists; synthesises final report | `call_triage_agent`, `call_threat_intel_agent`, `call_remediation_agent`, `call_quality_agent`                                   | Markdown: Executive Summary + Findings Table + Recommended Actions                      |
| TriageAgent       | Fetches and classifies Entra ID security events                         | `get_signin_logs_for_range`, `safe_query_signin_logs`, `query_security_alerts`, `query_mfa_events`, `get_privilege_audit_logs` | Markdown table: Alert ID\| Time \| Rule \| Impacted Entity \| Action Taken \| Verdict   |
| ThreatIntelAgent  | Enriches triage findings with threat intelligence                       | `get_risky_users_summary`, `get_threat_intel_indicators`, `list_open_incidents`                                                    | Markdown table with additional columns: Risk Score\| TI Match \| Confidence \| Priority |
| RemediationAgent  | Produces read-only remediation recommendations                          | None (pure LLM reasoning)                                                                                                                | Numbered list per finding, three tiers: containment / short-term / hardening            |
| QualityAgent      | Deduplicates, corrects verdicts, adds confidence scores                 | None (pure LLM reasoning)                                                                                                                | Polished final Markdown report                                                          |

---

## Tech Stack

| Layer                 | Technology                                                            |
| --------------------- | --------------------------------------------------------------------- |
| Agent framework       | `azure-ai-agents` >= 1.0.0b6 (GA SDK)                               |
| Backend language      | Python 3.12                                                           |
| Backend framework     | FastAPI >= 0.115, async throughout                                    |
| Backend server        | Uvicorn with`--reload` in dev                                       |
| Settings              | `pydantic-settings` — validated at import time                     |
| Auth (backend)        | `PyJWT[crypto]` RS256 + JWKS, `cryptography` for key construction |
| Auth (frontend)       | `@azure/msal-react` v3, `@azure/msal-browser` v4                  |
| Frontend framework    | React 18 + Vite 5 + TypeScript (strict)                               |
| Styling               | Tailwind CSS 3                                                        |
| Markdown rendering    | `react-markdown` + `remark-gfm`                                   |
| HTTP client (backend) | `httpx` (async, used for Sentinel REST)                             |
| Graph API             | `msgraph-sdk` >= 1.5.0                                              |
| Log Analytics         | `azure-monitor-query` >= 1.4.0 (async)                              |
| Azure identity        | `azure-identity` >= 1.19.0, `DefaultAzureCredential`              |
| Containerization      | Docker +`docker-compose` for local dev                              |
| Planned deployment    | Azure Container Apps                                                  |

---

## Detection Scenarios

| Scenario                     | What It Detects                                                                                     | Data Source                                             | KQL / API Approach                                                                                                                  |
| ---------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Impossible Travel            | Same user, sign-ins from locations >500 km apart within 60 minutes                                  | Microsoft Graph sign-in logs + Log Analytics SigninLogs | `safe_query_signin_logs` — filter by UserPrincipalName, inspect multiple Location values in 1-hour bins                          |
| Brute Force / Password Spray | >10 failed sign-ins for one user per hour (brute force); same source IP, >5 different users (spray) | Log Analytics SigninLogs                                | `safe_query_signin_logs` with `ResultType != 0`; `count() > 10` per user per hour                                             |
| MFA Fatigue / Bypass         | Single-factor auth where MFA is expected; >3 MFA push denials per IP per hour                       | Log Analytics SigninLogs                                | `query_mfa_events` — `AuthenticationRequirement == "singleFactorAuthentication"` OR `AuthenticationDetails has "MFA denied"` |
| Suspicious Admin Actions     | Role assignments to Global Admin / Privileged Role Admin / Application Admin; app permission grants | Microsoft Graph audit logs                              | `get_privilege_audit_logs` — `GET /auditLogs/directoryAudits?$filter=category eq 'RoleManagement'`                             |

---

## Key Design Decisions

**Why function tools instead of `ConnectedAgentTool`**

The `ConnectedAgentTool` class from the `azure-ai-projects` classic SDK is deprecated and retires March 31, 2027. The current GA `azure-ai-agents` SDK does not include it. Sub-agent routing is implemented as four async Python closures (`call_triage_agent`, etc.), each of which calls `_run_sub_agent()` — creating a dedicated Foundry thread, posting a task message, running the sub-agent to completion via `create_and_process()`, and returning the final message text to the Orchestrator.

**Why `fetch` + `ReadableStream` instead of `EventSource`**

The browser's native `EventSource` API cannot attach custom headers. Bearer tokens cannot be sent via `EventSource`. The frontend uses `fetch()` with `Authorization: Bearer <token>`, reads `response.body` as a `ReadableStream`, and manually parses the `"event: ...\ndata: ...\n\n"` wire format in `useSSE.ts`. This is the correct pattern for authenticated SSE in a web application.

**Why `asyncio.Queue` for the SSE bridge**

The `azure-ai-agents` SDK's `runs.stream()` is a synchronous context manager. FastAPI's `StreamingResponse` requires an async generator. The bridge runs the SDK stream in a thread pool via `asyncio.to_thread`, uses `loop.call_soon_threadsafe(queue.put_nowait, event)` to pass events safely from the thread to the async event loop, and yields them from the async generator. Sentinel's token acquisition uses the same pattern (`asyncio.to_thread`) because `DefaultAzureCredential.get_token()` is also synchronous.

---

## Quick Start (LOCAL_MODE — no Azure required)

```bash
# Clone
git clone <repo-url>
cd secops-fleet

# Configure (defaults to LOCAL_MODE=true — no Azure credentials needed)
cp .env.example .env

# Start both services
docker-compose up

# Open the UI
# http://localhost:5173

# Verify the backend health probe
curl http://localhost:8000/api/health
# {"status":"ok"}

# Test an SSE stream from the command line
curl -N -X POST http://localhost:8000/api/chat \
  -H "Content-Type: application/json" \
  -d '{"message": "pull alerts for the last 24 hours"}'
```

The fixture stream replays 8 pre-canned events with 150 ms delays to simulate the real agent execution trace.

---

## Directory Structure

```
secops-fleet/
├── .env.example               # All env vars with placeholder values
├── docker-compose.yml         # Local dev: backend :8000, frontend :5173
├── README.md                  # This file
├── docs/
│   ├── architecture.md        # Request lifecycle, SSE bridge, JWT flow
│   ├── agents.md              # Per-agent reference + how to add agents
│   ├── data-sources.md        # Graph, Log Analytics, Sentinel, LOCAL_MODE
│   ├── getting-started.md     # Azure setup + local dev walkthrough
│   └── security.md            # Auth, KQL injection, secrets, RBAC
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   ├── pytest.ini
│   ├── src/
│   │   ├── main.py            # FastAPI app, lifespan, CORS, dependency overrides
│   │   ├── config.py          # pydantic-settings Settings class
│   │   ├── agents/
│   │   │   └── registry.py    # AgentRegistry: initialize(), cleanup(), routing tools
│   │   ├── auth/
│   │   │   ├── dependencies.py    # get_current_user FastAPI dependency
│   │   │   └── jwt_validator.py   # JWKS fetch, RSA key construction, RS256 decode
│   │   ├── clients/
│   │   │   ├── foundry_client.py      # AgentsClient wrapper
│   │   │   ├── graph_client.py        # GraphServiceClient wrapper
│   │   │   ├── log_analytics_client.py # LogsQueryClient wrapper
│   │   │   └── sentinel_client.py     # httpx-based ARM REST client
│   │   ├── prompts/
│   │   │   ├── orchestrator.md
│   │   │   ├── triage.md
│   │   │   ├── threat_intel.md
│   │   │   ├── remediation.md
│   │   │   └── quality.md
│   │   ├── routers/
│   │   │   └── chat.py        # POST /api/chat, GET /api/health
│   │   ├── streaming/
│   │   │   ├── sse_router.py  # stream_agent_run(), fixture stream
│   │   │   └── event_bridge.py # AgentStreamEvent → AppSSEEvent translation
│   │   └── tools/
│   │       ├── graph_tools.py         # Tool functions for Graph client
│   │       ├── log_analytics_tools.py # Tool functions + KQL guard
│   │       └── sentinel_tools.py      # Tool functions for Sentinel client
│   └── tests/
│       ├── conftest.py        # RSA key fixtures, local/prod settings, mock clients
│       ├── test_auth.py
│       ├── test_streaming.py
│       └── test_tools.py
└── frontend/
    ├── Dockerfile
    ├── index.html
    └── src/
        ├── App.tsx
        ├── main.tsx
        ├── api/
        │   └── chatApi.ts         # fetch + Bearer token + ReadableStream
        ├── auth/
        │   ├── authProvider.tsx   # MsalProvider wrapper, LOCAL_MODE detection
        │   ├── msalConfig.ts      # MSAL configuration
        │   └── msalInstance.ts    # MSAL singleton
        ├── components/
        │   ├── chat/              # ChatPanel, InputBar, MessageBubble
        │   ├── layout/            # AppShell, LeftSidebar, RightPanel
        │   ├── sidebar/           # DateSearch, TargetedInvestigation, WorkflowTrace
        │   └── tracker/           # ActiveTracker
        ├── hooks/
        │   ├── useSSE.ts          # Stream consumer, state management
        │   └── useTracker.ts      # Pinned items state
        └── types/
            └── events.ts          # SSEEventType, Message, TraceStep, TrackedItem
```

---

## Documentation

| Document                                        | Contents                                                                                  |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------- |
| [docs/architecture.md](docs/architecture.md)       | Full request lifecycle, SSE bridge internals, JWT validation flow, CORS, thread lifecycle |
| [docs/agents.md](docs/agents.md)                   | Per-agent reference, prompt engineering notes, how to add a new agent                     |
| [docs/data-sources.md](docs/data-sources.md)       | Graph API, Log Analytics, Sentinel setup and usage; LOCAL_MODE fixture data               |
| [docs/getting-started.md](docs/getting-started.md) | Prerequisites, Azure setup steps, local dev, testing, common issues                       |
| [docs/security.md](docs/security.md)               | Auth architecture, JWT validation, KQL injection prevention, least privilege, roadmap     |
