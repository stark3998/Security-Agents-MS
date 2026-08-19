# Microsoft SecOps Multi-Agent Fleet

A purpose-built Microsoft security agentic solution running entirely on Azure. An Orchestrator agent receives natural-language investigation requests, delegates to specialist sub-agents, and streams the live execution trace to a React UI — powered by Azure AI Foundry Agent Service, Microsoft Graph API, Azure Log Analytics, Microsoft Sentinel, and Microsoft Defender XDR.

The v2 expansion adds **multi-signal correlation** and **AI-runtime threat detection**: two new specialist agents fuse identity, AI runtime telemetry, Defender XDR alerts, and threat intelligence into nine MITRE ATLAS / OWASP LLM tagged detections (`AITD-001`–`AITD-009`). These cover prompt injection, content-safety abuse, AI cost/rate abuse, coordinated prompt attacks, malicious models, anomalous AI source IPs, compromised accounts, app-telemetry × Defender confirmation, and threat-intel IP matches.

The v3 expansion adds **hypothesis-driven threat hunting**: a standalone HuntAgent (`POST /api/hunt/start`) runs an iterative generate-hypothesis → collect-evidence → evaluate-verdict loop, owns eight new MITRE ATT&CK–tagged detections (`AITD-010`–`AITD-017`) targeting identity and cloud-control abuse, and streams a structured audit trail as SSE to a dedicated Threat Hunt panel in the UI. A profile page gives authenticated users a decoded view of their Entra ID token, roles, and session metadata.

The system supports the original four identity detection scenarios — Impossible Travel, Brute Force, MFA Fatigue, and Suspicious Admin Actions — plus the 17 AI-runtime / correlation / hunt detections, and can be extended with additional agents and data sources. Every remediation recommendation is read-only and explicitly marked "REQUIRES HUMAN APPROVAL." No action is ever taken against a live environment automatically.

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
  +-- AgentRegistry (startup: creates all 7 Foundry agents)
  |
  +-- OrchestratorAgent  <-- receives user request
  |     |
  |     +-- call_triage_agent() --------> TriageAgent
  |     |                                   | get_signin_logs_for_range
  |     |                                   | safe_query_signin_logs
  |     |                                   | query_security_alerts
  |     |                                   | query_mfa_events
  |     |                                   | get_privilege_audit_logs
  |     |                                   | query_genai_content
  |     |                                   | query_azure_diagnostics
  |     |                                   | query_apim_logs
  |     |                                   |
  |     |                              [Microsoft Graph API]
  |     |                              [Azure Log Analytics]
  |     |                              [App Insights GenAI]
  |     |
  |     +-- call_ai_runtime_agent() ----> AIRuntimeAgent
  |     |                                   | detect_prompt_injection        (AITD-001)
  |     |                                   | detect_content_safety_burst    (AITD-002)
  |     |                                   | detect_rate_limit_cost_abuse   (AITD-003)
  |     |                                   | detect_coordinated_prompt_attack (AITD-005)
  |     |                                   | detect_malicious_ai_model      (AITD-006)
  |     |                                   | query_genai_content
  |     |                                   | query_azure_diagnostics
  |     |                                   | query_apim_logs
  |     |                                   |
  |     |                              [Microsoft Defender XDR]
  |     |                              [Azure Diagnostics]
  |     |                              [App Insights GenAI]
  |     |                              [API Management]
  |     |                              [preview tables*]
  |     |
  |     +-- call_correlation_agent() ---> CorrelationAgent
  |     |                                   | correlate_anomalous_source_ip  (AITD-004)
  |     |                                   | correlate_compromised_account  (AITD-007)
  |     |                                   | correlate_app_telemetry_defender (AITD-008)
  |     |                                   | correlate_threat_intel_ip      (AITD-009)
  |     |                                   | safe_query_signin_logs
  |     |                                   | query_security_alerts
  |     |                                   |
  |     |                              [Microsoft Defender XDR]
  |     |                              [Azure Diagnostics]
  |     |                              [App Insights GenAI]
  |     |                              [Azure Log Analytics]
  |     |                              [preview tables*]
  |     |
  |     +-- call_threat_intel_agent() --> ThreatIntelAgent
  |     |                                   | get_risky_users_summary
  |     |                                   | get_threat_intel_indicators
  |     |                                   | list_open_incidents
  |     |                                   | query_threat_intel_indicators_table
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
  |  (* preview tables are projected/not-GA and degrade gracefully)
  |
  +-- SSE streaming (async-native)
  |    async for update in orchestrator_agent.run(msg, stream=True) -> translate Content -> SSE
  |
  +-- POST /api/hunt/start  (separate SSE endpoint — no Agent Framework)
       HuntRunner.run(objective) -> generate_hypothesis -> tool calls -> evaluate -> ioc extraction -> conclude_hunt
       Stream: hunt_start / hypothesis_generated / tool_called / tool_result / hypothesis_evaluated / ioc_discovered / hunt_concluded
```

```
Frontend layout
+--------------------+---------------------------+----------------------+
|  Date-Specific     |                           |  Active Tracker      |
|  Searches          |   Chat Panel              |                      |
|                    |   (react-markdown + GFM   |  Artifact Type       |
|  Targeted          |    tables for findings)   |  [Alert / Case / IP] |
|  Investigations    |                           |                      |
|                    |   User msgs right-aligned |  ID / Value          |
|  Agent Workflow    |   Agent msgs left-aligned |                      |
|  Trace (live SSE)  |                           |  [Add to Tracker]    |
|                    |                           |                      |
|  [Clear]           |   [Input — disabled       |  Pinned items        |
|                    |    while streaming]       |  (click to hunt)     |
+--------------------+---------------------------+----------------------+

Threat Hunt Panel (full-screen, replaces chat when active):
+-------------------------------------------+------------------+
|  Hunt Objective input  [ Start Hunt ]      |  IOC Sidebar     |
|  Status: Hunting... / Complete             |  IP: 203.0.x.x   |
|                                            |  email@...       |
|  #1 Hypothesis (collapsible rationale)     |  model-name      |
|    detect_prompt_injection  1 finding High |                  |
|    correlate_threat_intel_ip  0 findings   |                  |
|    Verdict: confirmed · High confidence    |                  |
|                                            |                  |
|  Hunt Conclusion (Markdown report)         |                  |
+-------------------------------------------+------------------+

Profile Page: decoded Entra ID token, user roles, and session metadata
(LOCAL_MODE shows a placeholder — no MSAL session to decode)
```

---

## Agent Fleet

> Built on the **Microsoft Agent Framework**. For a capability-by-capability
> reference (agents, tools, orchestrations, workflows, MCP, A2A, middleware,
> memory, HITL/checkpointing, observability, evaluation, DevUI, hosting) see
> [docs/agent-framework/README.md](docs/agent-framework/README.md).

| Agent             | Purpose                                                                 | Registered Tools                                                                                                                         | Output                                                                                  |
| ----------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| OrchestratorAgent | Receives user requests; routes to specialists; synthesises final report | `call_*_agent` (6 specialists via `as_tool`) + `run_parallel_investigation` (Concurrent), `run_investigation_pipeline` (Sequential), `run_alert_handoff` (Handoff), `run_severity_debate` (GroupChat), `run_threat_hunt` (Magentic) | Markdown: Executive Summary + Findings Table + Recommended Actions                      |
| TriageAgent       | Fetches and classifies Entra ID security events and GenAI traffic       | `get_signin_logs_for_range`, `safe_query_signin_logs`, `query_security_alerts`, `query_mfa_events`, `get_privilege_audit_logs`, `query_genai_content`, `query_azure_diagnostics`, `query_apim_logs` | Markdown table: Alert ID\| Time \| Rule \| Impacted Entity \| Action Taken \| Verdict   |
| AIRuntimeAgent    | Detects AI-runtime threats (prompt injection, content safety, cost abuse, coordinated prompts, malicious models) | `detect_prompt_injection`, `detect_content_safety_burst`, `detect_rate_limit_cost_abuse`, `detect_coordinated_prompt_attack`, `detect_malicious_ai_model`, `query_genai_content`, `query_azure_diagnostics`, `query_apim_logs` | Markdown findings table (AITD-001/002/003/005/006) with MITRE ATLAS \| OWASP LLM \| NIST AI RMF \| IR Playbook tags |
| CorrelationAgent  | Fuses identity + AI runtime + Defender XDR + threat intel into cross-signal findings | `correlate_anomalous_source_ip`, `correlate_compromised_account`, `correlate_app_telemetry_defender`, `correlate_threat_intel_ip`, `safe_query_signin_logs`, `query_security_alerts` | Markdown findings table (AITD-004/007/008/009) with Signals Fused \| MITRE ATLAS \| OWASP LLM \| IR Playbook tags |
| ThreatIntelAgent  | Enriches triage findings with threat intelligence                       | `get_risky_users_summary`, `get_threat_intel_indicators`, `list_open_incidents`, `query_threat_intel_indicators_table`             | Markdown table with additional columns: Risk Score\| TI Match \| Confidence \| Priority |
| RemediationAgent  | Produces read-only remediation recommendations                          | None (pure LLM reasoning)                                                                                                                | Numbered list per finding, three tiers: containment / short-term / hardening            |
| QualityAgent      | Deduplicates, corrects verdicts, adds confidence scores                 | None (pure LLM reasoning)                                                                                                                | Polished final Markdown report                                                          |
| HuntAgent         | Hypothesis-driven threat hunting over identity and cloud-control signals; owns AITD-010..017. Runs as a standalone SSE service (`POST /api/hunt/start`) outside the Agent Framework. | `generate_hypothesis`, `evaluate_hypothesis`, `conclude_hunt` (reasoning) + 8 identity/cloud detection tools (AITD-010..017) + all correlation/AI-runtime tools | SSE stream of structured events; final `hunt_concluded` event carries a Markdown hunt report |

---

## Tech Stack

| Layer                 | Technology                                                            |
| --------------------- | --------------------------------------------------------------------- |
| Agent framework       | Microsoft Agent Framework (`agent-framework-core` / `-foundry` / `-orchestrations` / `-a2a` / `-azure-cosmos` / `-devui`) |
| Backend language      | Python 3.12+                                                          |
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

### Identity scenarios (TriageAgent)

| Scenario                     | What It Detects                                                                                     | Data Source                                             | KQL / API Approach                                                                                                                  |
| ---------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Impossible Travel            | Same user, sign-ins from locations >500 km apart within 60 minutes                                  | Microsoft Graph sign-in logs + Log Analytics SigninLogs | `safe_query_signin_logs` — filter by UserPrincipalName, inspect multiple Location values in 1-hour bins                          |
| Brute Force / Password Spray | >10 failed sign-ins for one user per hour (brute force); same source IP, >5 different users (spray) | Log Analytics SigninLogs                                | `safe_query_signin_logs` with `ResultType != 0`; `count() > 10` per user per hour                                             |
| MFA Fatigue / Bypass         | Single-factor auth where MFA is expected; >3 MFA push denials per IP per hour                       | Log Analytics SigninLogs                                | `query_mfa_events` — `AuthenticationRequirement == "singleFactorAuthentication"` OR `AuthenticationDetails has "MFA denied"` |
| Suspicious Admin Actions     | Role assignments to Global Admin / Privileged Role Admin / Application Admin; app permission grants | Microsoft Graph audit logs                              | `get_privilege_audit_logs` — `GET /auditLogs/directoryAudits?$filter=category eq 'RoleManagement'`                             |

### AI-runtime & correlation detections (AIRuntimeAgent / CorrelationAgent)

The first nine `AITD-*` detections are catalogued in full in
[docs/detections.md](docs/detections.md). Summary:

| Rule ID | Title | Agent | Signals Fused | MITRE ATLAS | OWASP LLM |
| --- | --- | --- | --- | --- | --- |
| AITD-001 | Prompt Injection / Jailbreak | AIRuntime | AppGenAIContent + ASimAgentEventLogs* + Defender SecurityAlert | AML.T0051, AML.T0054 | LLM01 |
| AITD-002 | Content Safety Burst | AIRuntime | AzureDiagnostics(4xx) + AppGenAIContent + ASimAgentEventLogs* | — | LLM01, LLM02 |
| AITD-003 | Rate-Limit / Cost Abuse | AIRuntime | AzureDiagnostics(429) + ApiManagementGatewayLogs(429) | AML.T0034 | — |
| AITD-004 | Anomalous Source IP for AI User | Correlation | AzureDiagnostics 7d baseline + SigninLogs risk | AML.T0024 | — |
| AITD-005 | Coordinated Prompt Attack | AIRuntime | AppGenAIContent SHA-256 prompt-hash | AML.T0051 | LLM01 |
| AITD-006 | Malicious AI Model | AIRuntime | Defender SecurityAlert + AlertEvidence + AADAgentRiskEvents* | AML.T0020, AML.T0010 | LLM05 |
| AITD-007 | Compromised Account | Correlation | AzureDiagnostics/AppGenAI failures + ASimAgentEventLogs* + SigninLogs failed sign-ins | — | LLM06 |
| AITD-008 | App Telemetry x Defender | Correlation | AppGenAIContent + AppTraces + Defender SecurityAlert | (from alert) | — |
| AITD-009 | Threat Intel IP Correlation | Correlation | ThreatIntelIndicators + AzureDiagnostics + AppTraces | AML.T0024 | — |

`*` marks a signal arm sourced from a projected/preview table (not GA) that
degrades gracefully — see [docs/detections.md](docs/detections.md).

### Threat hunt detections (HuntAgent — AITD-010..017)

Run by HuntAgent via `POST /api/hunt/start`. These rules fire during hypothesis-driven hunt iterations:

| Rule ID | Title | Signals | MITRE ATT&CK |
| --- | --- | --- | --- |
| AITD-010 | Service Principal Anomaly — New AI Resource Access | AuditLogs | T1098.001 |
| AITD-011 | OAuth Consent Phishing — AI Access Post-Consent | AuditLogs + AzureDiagnostics | T1566, T1528 |
| AITD-012 | Token Replay / Impossible Travel | SigninLogs | T1550.001 |
| AITD-013 | Bulk Export Anomaly via AI Endpoint | AzureDiagnostics | T1530, T1567 |
| AITD-014 | Sensitive Prompt Exfiltration | AppGenAIContent | T1048 |
| AITD-015 | AI Resource Provisioning by Unapproved Principal | AuditLogs | T1578 |
| AITD-016 | Subscription Privilege Escalation on AI Resource Group | AuditLogs | T1098, T1078.004 |
| AITD-017 | Model Registry Manipulation by Unapproved Principal | AuditLogs | T1195, T1578.002 |

---

## Key Design Decisions

**Why `as_tool` delegations and orchestration builders**

Specialists are exposed to the Orchestrator via `agent.as_tool(name="call_*_agent")`,
and multi-agent patterns use the Agent Framework orchestration builders
(`ConcurrentBuilder`, `SequentialBuilder`, `HandoffBuilder`, `GroupChatBuilder`,
`MagenticBuilder`) rather than hand-rolled fan-out. Agents are created client-side
from a single `FoundryChatClient` via `as_agent(...)`, so there are no
server-managed agent resources or threads to provision and delete. See
[docs/agent-framework/README.md](docs/agent-framework/README.md).

**Why `fetch` + `ReadableStream` instead of `EventSource`**

The browser's native `EventSource` API cannot attach custom headers. Bearer tokens cannot be sent via `EventSource`. The frontend uses `fetch()` with `Authorization: Bearer <token>`, reads `response.body` as a `ReadableStream`, and manually parses the `"event: ...\ndata: ...\n\n"` wire format in `useSSE.ts`. This is the correct pattern for authenticated SSE in a web application.

**Why async-native streaming**

The Agent Framework is async-native: `agent.run(message, stream=True)` yields
`AgentResponseUpdate` objects that the SSE route iterates directly and translates
to events — no thread pool, `asyncio.Queue`, or `call_soon_threadsafe` bridge is
needed. Sentinel's token acquisition still uses `asyncio.to_thread` because
`DefaultAzureCredential.get_token()` is synchronous.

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
│   ├── architecture.md        # Request lifecycle, SSE bridge, JWT flow, correlation flow, hunt flow
│   ├── agents.md              # Per-agent reference (incl. HuntAgent) + how to add agents
│   ├── data-sources.md        # Graph, Log Analytics, Sentinel, Defender XDR, LOCAL_MODE
│   ├── detections.md          # AITD-001..017 catalog, finding schema, standard refs
│   ├── getting-started.md     # Azure setup + local dev walkthrough
│   └── security.md            # Auth, KQL injection, AI-runtime threat model, secrets, RBAC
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
│   │   │   ├── defender_client.py      # Microsoft Defender XDR (Advanced Hunting + AlertEvidence)
│   │   │   ├── foundry_client.py      # AgentsClient wrapper
│   │   │   ├── graph_client.py        # GraphServiceClient wrapper
│   │   │   ├── log_analytics_client.py # LogsQueryClient wrapper (table-aware fixtures)
│   │   │   └── sentinel_client.py     # httpx-based ARM REST client
│   │   ├── models/
│   │   │   └── hunt.py        # HuntSession, HypothesisRecord dataclasses
│   │   ├── prompts/
│   │   │   ├── orchestrator.md
│   │   │   ├── triage.md
│   │   │   ├── ai_runtime.md
│   │   │   ├── correlation.md
│   │   │   ├── threat_intel.md
│   │   │   ├── remediation.md
│   │   │   ├── quality.md
│   │   │   └── hunt.md        # HuntAgent system prompt
│   │   ├── routers/
│   │   │   ├── chat.py        # POST /api/chat, GET /api/health
│   │   │   └── hunt.py        # POST /api/hunt/start (SSE)
│   │   ├── services/
│   │   │   └── hunt_runner.py # Iterative hypothesis-driven hunt loop
│   │   ├── streaming/
│   │   │   ├── sse_router.py  # stream_agent_run(), fixture stream
│   │   │   ├── fixtures.py    # keyword-selectable LOCAL_MODE SSE scenarios
│   │   │   └── event_bridge.py # framework Content → AppSSEEvent translation
│   │   └── tools/
│   │       ├── graph_tools.py         # Tool functions for Graph client
│   │       ├── log_analytics_tools.py # Tool functions + KQL guard
│   │       ├── sentinel_tools.py      # Tool functions for Sentinel client
│   │       ├── ai_runtime_tools.py    # AITD-001/002/003/005/006 detect_* tools + enhancers
│   │       ├── correlation_tools.py   # AITD-004/007/008/009 correlate_* tools
│   │       ├── hunt_tools.py          # generate_hypothesis, evaluate_hypothesis, conclude_hunt
│   │       ├── hunt_detection_tools.py # AITD-010..017 identity/cloud detection rules
│   │       ├── catalog_tools.py       # list_detection_patterns, get_coverage_by_technique
│   │       └── formatting.py          # CorrelationFinding schema + format_findings + _sanitize_literal
│   └── tests/
│       ├── conftest.py        # RSA key fixtures, local/prod settings, mock clients
│       ├── test_auth.py
│       ├── test_streaming.py
│       ├── test_tools.py
│       ├── test_ai_runtime_tools.py   # AIRuntime detect_* tools
│       ├── test_correlation_tools.py  # Correlation correlate_* tools
│       ├── test_defender_client.py    # Defender XDR client + fixtures
│       ├── test_log_analytics_tables.py # table-aware fixtures + preview gating
│       ├── test_hunt_tools.py         # hunt_tools reasoning functions
│       ├── test_hunt_runner.py        # HuntRunner integration tests
│       └── test_registry.py           # 7-agent fleet registration
└── frontend/
    ├── Dockerfile
    ├── index.html
    └── src/
        ├── App.tsx
        ├── main.tsx
        ├── api/
        │   ├── chatApi.ts         # fetch + Bearer token + ReadableStream
        │   └── errorHandler.ts    # ApiError class + handleApiResponse
        ├── auth/
        │   ├── authProvider.tsx   # MsalProvider wrapper, LOCAL_MODE detection
        │   ├── msalConfig.ts      # MSAL configuration
        │   └── msalInstance.ts    # MSAL singleton
        ├── components/
        │   ├── chat/              # ChatPanel (welcome chips), InputBar, MessageBubble
        │   ├── layout/            # AppShell, LeftSidebar, RightPanel
        │   ├── profile/           # ProfilePage, MsalProfilePage, TokenCard, jwt.ts
        │   ├── sidebar/           # DateSearch, TargetedInvestigation, AIThreatHunt, WorkflowTrace
        │   ├── tracker/           # ActiveTracker
        │   ├── ThreatHuntPanel.tsx # Hypothesis-driven hunt UI (SSE consumer)
        │   └── ui/
        │       └── ErrorToast.tsx  # Global error toast notifications
        ├── context/
        │   └── ErrorContext.tsx    # React error context + useErrorToast hook
        ├── hooks/
        │   ├── useSSE.ts          # Stream consumer, state management
        │   └── useTracker.ts      # Pinned items state
        └── types/
            ├── events.ts          # SSEEventType, Message, TraceStep, TrackedItem
            └── huntEvents.ts      # HuntEvent union type, HuntVerdict
```

---

## Documentation

| Document                                        | Contents                                                                                  |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------- |
| [docs/architecture.md](docs/architecture.md)       | Full request lifecycle, SSE bridge internals, JWT validation flow, CORS, thread lifecycle, correlation flow |
| [docs/agents.md](docs/agents.md)                   | Per-agent reference, prompt engineering notes, how to add a new agent                     |
| [docs/data-sources.md](docs/data-sources.md)       | Graph API, Log Analytics, Sentinel, Defender XDR setup and usage; LOCAL_MODE fixture data |
| [docs/detections.md](docs/detections.md)           | AITD-001..017 catalog, per-rule reference, preview-table degradation, finding schema, MITRE ATLAS + ATT&CK / OWASP LLM / NIST AI RMF refs |
| [docs/getting-started.md](docs/getting-started.md) | Prerequisites, Azure setup steps, local dev, testing, common issues                       |
| [docs/security.md](docs/security.md)               | Auth architecture, JWT validation, AI-runtime threat model, KQL injection prevention, least privilege, roadmap |
