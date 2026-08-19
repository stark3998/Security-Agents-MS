# Agent Guide

This document covers each of the seven agents in detail: their purpose, registered tools, decision logic, output format, and when they hand off. It also explains how to add a new agent and the reasoning behind the prompt structures.

The v2 fleet adds two specialist agents — **AIRuntimeAgent** (AI-runtime threat detection) and **CorrelationAgent** (cross-signal correlation) — alongside the original Orchestrator, Triage, ThreatIntel, Remediation, and Quality agents (plus a neutral **ManagerAgent** used to moderate the GroupChat and Magentic orchestrations). Both new specialists run deterministic rule tools that emit MITRE ATLAS / OWASP LLM / NIST AI RMF / IR-playbook tags which must be preserved verbatim downstream. See [detections.md](detections.md) for the rule catalog.

The v3 expansion adds the **HuntAgent** — a hypothesis-driven threat hunting service that runs as a standalone SSE endpoint (`POST /api/hunt/start`) outside the Agent Framework. It owns AITD-010 through AITD-017 (identity and cloud-control detections) and adds an LLM-driven iterative hunt loop: generate hypothesis → collect evidence via detection tools → evaluate verdict → pivot or conclude.

> Agents are built on the Microsoft Agent Framework via `FoundryChatClient.as_agent(...)`.
> For the framework capability reference (tools, orchestrations, workflows, MCP,
> A2A, middleware, memory, HITL, observability, etc.) see
> [agent-framework/README.md](agent-framework/README.md).

---

## OrchestratorAgent

**Prompt file:** `backend/src/prompts/orchestrator.md`

**Purpose:** Receives all user requests, classifies the investigation type, delegates to specialist agents in the right sequence, and synthesises their outputs into a final report.

### Registered Tools

The orchestrator delegates to the six specialists (each exposed as a tool via
`agent.as_tool()`) and can fan work out through Agent Framework orchestrations:

| Tool (function name) | What it does |
|---|---|
| `call_triage_agent(task)` | Delegate sign-in/alert triage to TriageAgent (`as_tool`) |
| `call_ai_runtime_agent(task)` | Delegate AI-runtime detection to AIRuntimeAgent (`as_tool`) |
| `call_correlation_agent(task)` | Delegate cross-signal correlation to CorrelationAgent (`as_tool`) |
| `call_threat_intel_agent(task)` | Delegate threat-intel enrichment to ThreatIntelAgent (`as_tool`) |
| `call_remediation_agent(task)` | Delegate remediation guidance to RemediationAgent (`as_tool`) |
| `call_quality_agent(task)` | Delegate report review to QualityAgent (`as_tool`) |
| `run_parallel_investigation(task)` | Fan out to Triage+AIRuntime+Correlation+ThreatIntel via `ConcurrentBuilder`, merge briefs |
| `run_investigation_pipeline(task)` | Ordered Triage → ThreatIntel → Quality via `SequentialBuilder` |
| `run_alert_handoff(task)` | Route one alert to a specialist via `HandoffBuilder` |
| `run_severity_debate(task)` | Moderated severity debate via `GroupChatBuilder` (ManagerAgent selects speakers) |
| `run_threat_hunt(task)` | Open-ended hunt via `MagenticBuilder` (planning manager) |

These are built in `AgentRegistry._build_orchestrator_tools()`: the six
delegations come from `specialist.as_tool(name="call_*_agent", arg_name="task")`,
and the five orchestration closures build the corresponding workflow and run it.
The orchestrator also carries `AuditLoggingMiddleware` + `SecurityGuardMiddleware`
(the guard short-circuits prompt-injection attempts). When the
`ENABLE_REMOTE_SOC_A2A` flag is set, a remote partner-SOC agent is added as an
extra `call_remote_soc` delegation over A2A.

### Decision Logic

The Orchestrator's prompt specifies explicit routing rules:

```
"pull alerts", "hunt alerts", "check for threats"
  -> TriageAgent first, then ThreatIntelAgent, then QualityAgent

"prompt injection", "jailbreak", "content safety", "AI cost/rate abuse",
"malicious model", "hunt AI threats"
  -> AIRuntimeAgent

"correlate", "cross-signal", "compromised account", "threat-intel IP",
"anomalous AI source IP"
  -> CorrelationAgent

"correlate all signals" / "run all AI detections"
  -> run_parallel_investigation (Concurrent fan-out), then Remediation, then Quality

"investigate and report"
  -> run_investigation_pipeline (Sequential Triage -> ThreatIntel -> Quality)

"route this alert" / "who should own this alert"
  -> run_alert_handoff (Handoff routing)

"debate the severity" / "get a second opinion"
  -> run_severity_debate (GroupChat)

"hunt for anything suspicious" / "proactive threat hunt"
  -> run_threat_hunt (Magentic)

"investigate [alert/case/IP/model/prompt-hash]"
  -> TriageAgent (with target), then ThreatIntelAgent

"remediation for..." or "what should I do about..."
  -> RemediationAgent

"review/polish/improve report"
  -> QualityAgent only
```

For a full identity investigation, the pipeline is: `Triage → ThreatIntel → Remediation → Quality`. For an AI-runtime investigation, the pipeline is typically `AIRuntime → Correlation → ThreatIntel → Remediation → Quality`. For targeted queries, the Orchestrator may skip some agents.

The Orchestrator must preserve the MITRE ATLAS / OWASP LLM / NIST AI RMF / IR-playbook tags emitted by the AIRuntime and Correlation sub-agents verbatim — never inventing or dropping technique IDs.

### Output Format

The Orchestrator synthesises all sub-agent responses into a single Markdown report:

```markdown
## Executive Summary
2-3 sentences summarising the security posture finding.

## Findings

| Rule ID | Severity | Description | Affected Entity | MITRE ATLAS | OWASP LLM | IR Playbook | Verdict |
|---|---|---|---|---|---|---|---|
| ... | ... | ... | ... | ... | ... | ... | ... |

## Recommended Actions
1. Action item — REQUIRES HUMAN APPROVAL
2. Action item — REQUIRES HUMAN APPROVAL
```

### Handoff Conditions

The Orchestrator sequences specialists by calling their `as_tool` delegations one
after another (passing each output as the next input), or fans them out in
parallel via `run_parallel_investigation` (`ConcurrentBuilder`). The final
response is only emitted once the necessary sub-agents have completed and the
report has been synthesised.

---

## TriageAgent

**Prompt file:** `backend/src/prompts/triage.md`

**Purpose:** Fetches and classifies Entra ID security events. The first specialist in the investigation pipeline.

### Registered Tools

| Tool | Data Source | What It Returns |
|---|---|---|
| `get_signin_logs_for_range(start_iso, end_iso, user_upn?)` | Microsoft Graph `GET /auditLogs/signIns` | Markdown table: Time, User, IP Address, Location, Result, Auth Method (max 50 rows) |
| `safe_query_signin_logs(where_clause?, hours_back?)` | Log Analytics `SigninLogs` table | Markdown table: TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, ResultDescription, AuthenticationRequirement, ConditionalAccessStatus (max 100 rows) |
| `query_security_alerts(severity?, hours_back?)` | Log Analytics `SecurityAlert` table | Markdown table: TimeGenerated, AlertName, AlertSeverity, Description, Entities, RemediationSteps (max 50 rows) |
| `query_mfa_events(hours_back?)` | Log Analytics `SigninLogs` table | Markdown table: summarised by IP and hour, showing AttemptCount and affected Users |
| `get_privilege_audit_logs(start_iso, end_iso)` | Microsoft Graph `GET /auditLogs/directoryAudits` for categories: RoleManagement, ApplicationManagement, Policy | Markdown table: Time, Action, Category, Actor, Target, Result |
| `query_genai_content(content_flag?, hours_back?)` | Log Analytics `AppGenAIContent` table | Markdown table of GenAI interactions (UserId, AgentName, DeploymentName, ContentSafetyFlag, ClientIP) — single-signal enhancer shared with AIRuntimeAgent |
| `query_azure_diagnostics(status_code?, hours_back?)` | Log Analytics `AzureDiagnostics` (Cognitive Services) | Markdown table of AI resource logs (httpStatusCode_d, statusReason, CallerIPAddress, identity_claim_upn_s) — shared enhancer |
| `query_apim_logs(status_code?, hours_back?)` | Log Analytics `ApiManagementGatewayLogs` | Markdown table of APIM gateway logs (ApiId, CallerIpAddress, ResponseCode, Url) — shared enhancer |

### Decision Logic

The triage prompt defines a workflow:

1. **FETCH** — choose the right tool based on what was asked:
   - Sign-in anomalies: `get_signin_logs_for_range` or `safe_query_signin_logs`
   - Security alerts: `query_security_alerts`
   - MFA issues: `query_mfa_events`
   - Privilege actions: `get_privilege_audit_logs`

2. **ANALYZE** — for each event, identify: event type, impacted entities (UPN, IP, hostname), mitigating factors (was the action blocked? is the IP trusted?).

3. **CLASSIFY** — assign one of three verdicts:
   - **TRUE POSITIVE**: Action was allowed AND involves anomalous behaviour or known-bad indicators
   - **FALSE POSITIVE**: Action was blocked by system, or is a known benign admin action
   - **REQUIRES INVESTIGATION**: Insufficient context to determine

The prompt includes specific detection patterns with query hints:

- **Impossible Travel**: Query `safe_query_signin_logs` filtering on UserPrincipalName; look for multiple Location values in the result. >500 km apart within 60 minutes = positive signal.
- **Brute Force**: `safe_query_signin_logs` with `ResultType != 0`; >10 failures per user per hour.
- **Password Spray**: `safe_query_signin_logs`; same source IP, >5 different users failing then one succeeding.
- **Suspicious Admin Actions**: `get_privilege_audit_logs`; role assignments to Global Administrator, Privileged Role Administrator, Application Administrator; or app permission grants.
- **MFA Fatigue/Bypass**: `query_mfa_events`; `AuthenticationRequirement == "singleFactorAuthentication"` where MFA is expected, or `AuthenticationDetails has "MFA denied"` with >5 denials in 10 minutes.

### Output Format

```markdown
| Alert ID | Time (UTC) | Rule/Description | Impacted User/Host | Action Taken | Verdict & Rationale |
|---|---|---|---|---|---|
| ... | ... | ... | ... | ... | ... |
```

### Handoff Conditions

TriageAgent returns its Markdown table to the Orchestrator. The Orchestrator passes this output (as the `task` string) to ThreatIntelAgent. When the triage surfaces AI-runtime indicators (GenAI content flags, Cognitive Services 4xx/429, APIM throttling), the Orchestrator routes next to the AIRuntimeAgent for deep detection.

---

## AIRuntimeAgent

**Prompt file:** `backend/src/prompts/ai_runtime.md`

**Purpose:** Detects threats against generative-AI workloads (Azure OpenAI / Foundry agents / Copilot Studio) — prompt injection, jailbreaks, content-safety abuse, AI cost/rate abuse, coordinated prompt campaigns, and malicious or unsanctioned models. Owns rules `AITD-001`, `AITD-002`, `AITD-003`, `AITD-005`, and `AITD-006` (see [detections.md](detections.md)).

### Registered Tools

| Tool | Rule | What It Fuses |
|---|---|---|
| `detect_prompt_injection(hours_back?)` | AITD-001 | `AppGenAIContent` + `ASimAgentEventLogs`* + Defender `SecurityAlert` (PromptInjection); fires at >=3 signals in 10m |
| `detect_content_safety_burst(hours_back?)` | AITD-002 | `AzureDiagnostics` (content_filter 4xx) + `AppGenAIContent` flags + `ASimAgentEventLogs`*; fires at >=3 in 1h |
| `detect_rate_limit_cost_abuse(hours_back?)` | AITD-003 | `AzureDiagnostics` (429) + `ApiManagementGatewayLogs` (429) per caller; fires at >=5 per caller |
| `detect_coordinated_prompt_attack(hours_back?)` | AITD-005 | `AppGenAIContent` grouped by SHA-256 `PromptHash`; fires at >=3 services OR >=5 agents |
| `detect_malicious_ai_model(hours_back?)` | AITD-006 | Defender `SecurityAlert` (MaliciousModel) + `AlertEvidence` (file hash) + `AADAgentRiskEvents`*; fires on any alert |
| `query_genai_content`, `query_azure_diagnostics`, `query_apim_logs` | — | Single-signal readers for pivoting (shared with TriageAgent) |

`*` = projected/preview table; the arm degrades gracefully when not GA.

### Decision Logic

From `ai_runtime.md`:

1. Pick the rule-tool(s) matching the request. For a broad "hunt AI threats", run all five `detect_*` tools.
2. Reason across results and pivot: if `detect_prompt_injection` fires, also run `detect_coordinated_prompt_attack` to check for a campaign; if `detect_malicious_ai_model` fires, pull the model file hash from its evidence.
3. Use the single-signal readers (`query_genai_content`, `query_azure_diagnostics`, `query_apim_logs`) to gather supporting evidence for triage.

Each rule tool runs single-table KQL per signal arm and correlates/thresholds in Python, so behaviour is identical in `LOCAL_MODE` and against a real workspace.

### Tagging Discipline

Each rule-tool returns a structured `CorrelationFinding` carrying **MITRE ATLAS**, **OWASP LLM**, **NIST AI RMF**, severity, and IR-playbook tags. The agent must:

- Preserve those tags **verbatim** — never invent or alter technique IDs.
- When a finding is marked `degraded` (a preview signal such as `ASimAgentEventLogs` was skipped), state that explicitly and lower confidence accordingly (capped at Medium).
- Keep every remediation action marked `"— REQUIRES HUMAN APPROVAL"` (advisory only).

### Output Format

A Markdown findings table — `Rule | Fired | Severity | Entity | MITRE ATLAS | OWASP LLM | IR Playbook | Evidence` — followed by the per-finding detail rendered by `format_findings()`. Time references use ISO 8601.

### Handoff Conditions

Returns its findings to the Orchestrator, which typically routes next to the CorrelationAgent to fuse the AI-runtime findings with identity and Defender signals.

---

## CorrelationAgent

**Prompt file:** `backend/src/prompts/correlation.md`

**Purpose:** Fuses signals across identity (Entra ID sign-ins), AI runtime telemetry (Azure Diagnostics / App Insights), Defender XDR alerts, and threat intelligence to surface multi-domain threats that no single source reveals. Owns rules `AITD-004`, `AITD-007`, `AITD-008`, and `AITD-009` (see [detections.md](detections.md)).

### Registered Tools

| Tool | Rule | What It Fuses |
|---|---|---|
| `correlate_anomalous_source_ip(user_upn?, hours_back?)` | AITD-004 | `AzureDiagnostics` caller IPs vs a 7d `SigninLogs` baseline + sign-in risk; fires on any new IP |
| `correlate_compromised_account(hours_back?)` | AITD-007 | AI-service failures (`AzureDiagnostics` + `ASimAgentEventLogs`*) + `SigninLogs` failed sign-ins; fires on AI failure AND >=3 failed sign-ins |
| `correlate_app_telemetry_defender(hours_back?)` | AITD-008 | `AppGenAIContent` + `AppTraces` entities confirmed by a Defender `SecurityAlert` for the same entity |
| `correlate_threat_intel_ip(hours_back?)` | AITD-009 | active `ThreatIntelIndicators` IPs matched against `AzureDiagnostics` + `AppTraces` caller IPs |
| `safe_query_signin_logs`, `query_security_alerts` | — | Pivots into identity logs and platform alerts |

`*` = projected/preview table; the arm degrades gracefully when not GA.

### Decision Logic

From `correlation.md`:

1. Run the correlation tool(s) matching the request; for "correlate all signals", run all four.
2. Always state which signals were fused and the join key (user, IP, entity, or prompt hash).
3. Chain detections: a `correlate_threat_intel_ip` hit → run `correlate_anomalous_source_ip` for that user → confirm with `correlate_app_telemetry_defender`.

### Tagging Discipline

Each tool returns structured findings with **MITRE ATLAS**, **OWASP LLM**, **NIST AI RMF**, severity, confidence, and IR-playbook tags. The agent must:

- Preserve them **verbatim** — never invent technique IDs.
- If a finding is degraded (a preview signal such as `ASimAgentEventLogs` was unavailable), say so and lower confidence (capped at Medium).
- Keep remediation guidance advisory only — every action marked `"— REQUIRES HUMAN APPROVAL"`.

### Output Format

A Markdown findings table — `Rule | Signals Fused | Entity | Severity | MITRE ATLAS | OWASP LLM | IR Playbook | Verdict` — followed by the per-finding detail rendered by `format_findings()`. Time references use ISO 8601.

### Handoff Conditions

Returns the correlated findings to the Orchestrator, which passes them to ThreatIntelAgent for enrichment, then RemediationAgent and QualityAgent.

---

## HuntAgent

**Prompt file:** `backend/src/prompts/hunt.md`

**Purpose:** Hypothesis-driven, adaptive threat hunting across identity and cloud-control signals. Unlike the other agents, HuntAgent does NOT run inside the Agent Framework — it is driven by a standalone `HuntRunner` service (`backend/src/services/hunt_runner.py`) exposed via a dedicated SSE endpoint (`POST /api/hunt/start`). It owns AITD-010 through AITD-017.

> **Note:** The Orchestrator's `run_threat_hunt` tool (Magentic orchestration) is a separate capability for open-ended LLM-driven hunts within the chat flow. HuntAgent / HuntRunner is the structured, hypothesis-driven hunting surface accessible from the Threat Hunt panel in the UI.

### Architecture

```
POST /api/hunt/start  { "objective": "..." }
  -> HuntRunner.run(objective)          # async generator of typed events
       for iteration in range(1, 6):
         1. generate_hypothesis(objective, history_json)
                -> LLM (FoundryClient.complete) or LOCAL_MODE fixture
                -> { hypothesis, signals_to_query, rationale }
         2. For each signal in signals_to_query:
                -> TOOL_REGISTRY[signal]()        # detection or correlation tool
                -> emit tool_called / tool_result / tool_error events
         3. evaluate_hypothesis(hypothesis, combined_evidence)
                -> LLM or LOCAL_MODE fixture
                -> { verdict, confidence, pivot_to, summary }
         4. Extract IOCs (IPs, emails, model names) from evidence text (regex)
         5. If verdict confirmed/high: break
            If pivot_to set: update objective, continue
       conclude_hunt(session_json)
                -> LLM or LOCAL_MODE fixture -> Markdown report
  <- SSE stream of typed JSON events
```

### SSE Event Sequence

Per iteration: `hypothesis_generated` → `tool_called` → `tool_result` (or `tool_error`) → `hypothesis_evaluated` → `ioc_discovered` (×n)

Framed by `hunt_start` at the beginning and `hunt_concluded` at the end.

| Event type | Key fields |
|---|---|
| `hunt_start` | `session_id`, `objective`, `timestamp` |
| `hypothesis_generated` | `iteration`, `hypothesis`, `signals_to_query`, `rationale` |
| `tool_called` | `iteration`, `tool` |
| `tool_result` | `iteration`, `tool`, `finding_count`, `severity`, `summary` |
| `tool_error` | `iteration`, `tool`, `message` |
| `hypothesis_evaluated` | `iteration`, `verdict`, `confidence`, `pivot_to`, `summary` |
| `ioc_discovered` | `ioc_type` (ip/email/model), `value`, `context` |
| `hunt_concluded` | `total_iterations`, `findings_count`, `ioc_count`, `report_markdown` |
| `error` | `message` |

### Registered Tools

**Reasoning tools** (drive the loop, in `backend/src/tools/hunt_tools.py`):

| Tool | What it does |
|---|---|
| `generate_hypothesis(objective, history_json)` | Asks the LLM for the next testable hypothesis + signals to query; returns JSON `{hypothesis, signals_to_query, rationale}`. Falls back to rotation of pre-defined tool sets when LOCAL_MODE or no Foundry client. |
| `evaluate_hypothesis(hypothesis, evidence)` | Asks the LLM to assess whether collected evidence supports the hypothesis; returns JSON `{verdict, confidence, pivot_to, summary}`. |
| `conclude_hunt(session_json)` | Produces a Markdown hunt report with Executive Summary, Hypothesis Chain table, Confirmed Findings, IOCs, and Recommended Actions (all marked REQUIRES HUMAN APPROVAL). |

**Detection tools** (signal gathering, in `backend/src/tools/hunt_detection_tools.py`):

| Tool | Rule | Signals |
|---|---|---|
| `detect_service_principal_anomaly` | AITD-010 | AuditLogs |
| `detect_oauth_consent_phishing` | AITD-011 | AuditLogs + AzureDiagnostics |
| `detect_token_replay_impossible_travel` | AITD-012 | SigninLogs |
| `detect_bulk_export_anomaly` | AITD-013 | AzureDiagnostics |
| `detect_sensitive_prompt_exfil` | AITD-014 | AppGenAIContent |
| `detect_ai_resource_provisioning_anomaly` | AITD-015 | AuditLogs |
| `detect_subscription_privilege_escalation` | AITD-016 | AuditLogs |
| `detect_model_registry_manipulation` | AITD-017 | AuditLogs |

All correlation tools (AITD-004..009) are also registered in the `TOOL_REGISTRY` so a generated hypothesis can call them:

| Tool | Rule |
|---|---|
| `correlate_anomalous_source_ip` | AITD-004 |
| `correlate_compromised_account` | AITD-007 |
| `correlate_app_telemetry_defender` | AITD-008 |
| `correlate_threat_intel_ip` | AITD-009 |
| `detect_prompt_injection` | AITD-001 |
| `detect_content_safety_burst` | AITD-002 |
| `detect_rate_limit_cost_abuse` | AITD-003 |
| `detect_coordinated_prompt_attack` | AITD-005 |
| `detect_malicious_ai_model` | AITD-006 |

**Catalog tools** (discovery, in `backend/src/tools/catalog_tools.py`):

| Tool | What it returns |
|---|---|
| `list_detection_patterns()` | Full AITD catalog as a Markdown table (all 17 rules with tier, agent, signals, MITRE tags, severity, IR playbook) |
| `get_coverage_by_technique(technique_id)` | All rules covering a given MITRE ATLAS / ATT&CK / OWASP LLM ID |

### Decision Logic

From `hunt.md`:

1. Call `generate_hypothesis` with the objective and prior hypothesis history.
2. Run the relevant signal tools (`detect_*`, `correlate_*`) returned in `signals_to_query`.
3. Call `evaluate_hypothesis` with the collected evidence.
4. If verdict is `confirmed` or `denied` with High confidence, or after 5 iterations: call `conclude_hunt` and emit the final report.
5. If verdict is `partial` or `insufficient`, or confidence is Low/Medium: use `pivot_to` as the next objective and repeat.

### Tagging Discipline

- MITRE ATLAS / ATT&CK / OWASP LLM / NIST AI RMF tags from tool output are preserved verbatim — never invented.
- All recommended actions are marked `"— REQUIRES HUMAN APPROVAL"`.
- Maximum 5 hypothesis iterations per hunt session.
- IOCs discovered (IPs, emails, model names) are tracked across all iterations via regex extraction.

### Output Format

Produces a `hunt_concluded` SSE event carrying a Markdown report:

```markdown
## Hunt Report — {title}

**Objective:** {objective}

### Executive Summary
...

### Hypothesis Chain
| # | Hypothesis | Verdict | Confidence |
|---|---|---|---|

### Confirmed Findings
- AITD-NNN: ...

### IOCs Discovered
| Type | Value |
|---|---|

### Recommended Actions — REQUIRES HUMAN APPROVAL
1. ...
```

---

## ThreatIntelAgent

**Prompt file:** `backend/src/prompts/threat_intel.md`

**Purpose:** Enriches TriageAgent findings with threat intelligence — Entra ID risk scores, Sentinel TI indicators, and open Sentinel incidents.

### Registered Tools

| Tool | Data Source | What It Returns |
|---|---|---|
| `get_risky_users_summary()` | Microsoft Graph `GET /identityProtection/riskyUsers?$filter=riskLevel eq 'high'` | Markdown table: User, Risk Level, Risk State, Last Updated |
| `get_threat_intel_indicators(keyword: str)` | Sentinel REST API `GET /threatIntelligence/main/indicators?$filter=contains(displayName,'{keyword}')` | Markdown table: Display Name, Type, Value, Confidence, Threat Types |
| `list_open_incidents(severity?)` | Sentinel REST API `GET /incidents` | Markdown table: Incident ID, Title, Severity, Status, Created, Description (truncated to 120 chars) |
| `query_threat_intel_indicators_table(indicator_type?, days_back?)` | Log Analytics `ThreatIntelIndicators` table | Markdown table: TimeGenerated, ObservableType, ObservableValue, ConfidenceScore, ThreatType, SourceSystem (active indicators only) |

### Decision Logic

For each suspicious IP or user identified in the TriageAgent output:

1. Call `get_risky_users_summary()` to check Entra ID Identity Protection risk scores for all involved users.
2. Call `get_threat_intel_indicators(ip_or_domain)` for each suspicious IP address or domain name.
3. Call `list_open_incidents()` to cross-reference with existing Sentinel incidents.
4. Cross-reference findings with known attack patterns.

The agent receives the full TriageAgent output as its task and is expected to extract relevant entities (UPNs, IPs) from that text.

### Output Format

Enriched Markdown table extending the triage output with:

```
| ... (triage columns) ... | Risk Score | TI Match | Confidence | Recommended Priority |
```

### Handoff Conditions

Returns enriched findings to the Orchestrator, which passes them to RemediationAgent.

---

## RemediationAgent

**Prompt file:** `backend/src/prompts/remediation.md`

**Purpose:** Produces read-only remediation recommendations for confirmed True Positive findings. Explicitly prohibited from executing any write operations.

### Registered Tools

None by default — the RemediationAgent is a read-only advisor that reasons over
the text it receives:

```python
tools=self._remediation_tools()   # [] by default
```

When the `ENABLE_APPROVAL_REMEDIATION` flag is set, it instead carries three
approval-gated write tools (`disable_user_account`, `isolate_device`,
`revoke_sessions`), each declared `@tool(approval_mode="always_require")` so the
framework pauses for analyst approval before executing. See
[agent-framework/05-middleware-and-approval.md](agent-framework/05-middleware-and-approval.md).

The prompt reinforces this:
```
CRITICAL CONSTRAINT: You do NOT execute any API calls that write, modify, or delete data.
You do NOT disable accounts, revoke tokens, modify policies, or take any active remediation action.
```

### Decision Logic

For each confirmed True Positive finding received from the Orchestrator:

1. Produce **immediate containment steps** — actions that stop active compromise (e.g., "Revoke all active sessions for user X").
2. Produce **short-term remediation** — close the vulnerability that was exploited (e.g., "Enable MFA enforcement on Conditional Access policy Y").
3. Produce **long-term hardening** — architectural changes to prevent recurrence (e.g., "Implement named location policy for country-based restrictions").

Every action is appended with `"— REQUIRES HUMAN APPROVAL"`.

### Output Format

```
For Finding: [Alert ID / Description]

1. Immediate Containment
   - Revoke all active sessions for user@domain.com — REQUIRES HUMAN APPROVAL

2. Short-term Remediation
   - Enable MFA enforcement on the "All Users" Conditional Access policy — REQUIRES HUMAN APPROVAL

3. Long-term Hardening
   - Implement named location policy restricting sign-ins from high-risk countries — REQUIRES HUMAN APPROVAL
```

### Handoff Conditions

Returns recommendations to the Orchestrator, which passes the combined triage + TI + remediation output to QualityAgent for final review.

---

## QualityAgent

**Prompt file:** `backend/src/prompts/quality.md`

**Purpose:** Final review step. Deduplicates findings, corrects misclassified verdicts, adds confidence scores, and rewrites technical jargon for an executive audience.

### Registered Tools

None. Pure LLM reasoning over received text (`tools=[]`).

### Decision Logic

Reviews the combined output from Triage, ThreatIntel, and Remediation agents:

1. **Remove duplicates** — the same finding may appear with slightly different wording from different agents.
2. **Correct misclassified verdicts** — for example, an action that was blocked by a Conditional Access policy but marked True Positive should be reclassified.
3. **Ensure completeness** — every finding must have a Verdict and Rationale column populated.
4. **Rewrite for clarity** — replace technical jargon (e.g., "ResultType 50126") with plain English ("Invalid username or password — account does not exist in the directory").
5. **Add confidence scores** — High/Medium/Low based on evidence quality:
   - High: multiple corroborating signals (TI match + risk score + anomalous behaviour)
   - Medium: single signal with contextual support
   - Low: single signal with no corroboration

### Output Format

Produces the final polished Markdown report matching the Orchestrator's expected format:

```markdown
## Executive Summary
...

## Findings
| Alert ID | Severity | Description | Affected User/Host | Verdict | Confidence |
|---|---|---|---|---|---|
...

## Recommended Actions
1. ...
```

### Handoff Conditions

This is the final step. QualityAgent output is returned to the Orchestrator, which emits it as the final `done` SSE event.

---

## How to Add a New Agent

### Step 1: Create the prompt file

Create `backend/src/prompts/{name}.md`. Follow the existing patterns:
- State the agent's role in the first sentence.
- Define a numbered workflow.
- List specific tool names and when to use each.
- Specify the exact output format (table columns, section headers).

### Step 2: Register the agent in `registry.py`

In `AgentRegistry.initialize()`, import your tool functions and build the agent
from the chat client:

```python
from ..tools.my_new_tools import my_tool_function, another_tool

my_new_agent = client.as_agent(
    name="MyNewAgent",
    instructions=load_prompt("my_new_agent"),
    require_per_service_call_history_persistence=True,
    tools=[my_tool_function, another_tool],   # plain callables are auto-wrapped
)
```

Add it to `self._agents` so `get_agent("my_new_agent")` resolves.

### Step 3: Write the tool functions

Create `backend/src/tools/my_new_tools.py`. Each tool function must:

- Be an `async def` at module level (not a method)
- Have a detailed docstring (Foundry uses this as the tool description)
- Accept primitive-typed parameters (str, int, float, bool, or list/dict of those)
- Return a string (Markdown tables work well)

```python
async def my_tool_function(query: str, hours_back: int = 24) -> str:
    """Fetch data for the given query.

    query: description of what to search for.
    hours_back: lookback window in hours (max 168).
    """
    ...
    return _rows_to_markdown(rows)
```

Tool functions use module-level singleton clients injected by `init_*_tools()` functions. Follow the pattern in `graph_tools.py`.

### Step 4: Add a delegation tool to the Orchestrator

In `_build_orchestrator_tools()`, expose the new agent as a delegation tool:

```python
my_new_agent.as_tool(
    name="call_my_new_agent",
    arg_name="task",
    description="Delegate [description] to the MyNewAgent.",
)
```

Add it to the returned list (the orchestrator picks it up as a tool named
`call_my_new_agent`; the `agent` in the name makes the UI render an
`agent_transfer`).

### Step 5: Update the Orchestrator prompt

Add the new agent to the specialist list in `backend/src/prompts/orchestrator.md` and add a routing rule:

```markdown
- **MyNewAgent**: [purpose description]

## Routing Rules
- "[trigger phrase]" -> call MyNewAgent
```

### Step 6: Test

In LOCAL_MODE no agents are built — the chat route serves a canned fixture stream — so add a unit test in `backend/tests/test_tools.py` (or `test_registry.py`) following the existing patterns, mocking the client singleton or the tool clients.

---

## Prompt Engineering Notes

**Why prompts are Markdown files, not inline strings**

Prompts are stored in `src/prompts/*.md` and loaded by `load_prompt(name)` at agent creation. This separation means:
- Prompt changes don't require code changes or re-deploys (in a future hot-reload scenario).
- Diff-friendly: a prompt change shows as a clean diff in the prompts directory.
- The Foundry agent `instructions` field accepts plain text; the Markdown formatting helps structure the agent's reasoning even if Foundry doesn't render it.

**Why the Triage prompt includes explicit KQL query hints**

The TriageAgent's detection patterns include specific tool names and WHERE clause fragments as hints. Without these, the LLM must infer the correct tool from the tool description alone. Explicit hints reduce tool hallucination (inventing tool names that don't exist) and ensure the agent queries the right table with the right filter parameters.

**Why the Remediation prompt opens with a CRITICAL CONSTRAINT**

Placing the read-only constraint at the top of the system prompt, in uppercase, before any workflow description ensures it is in the earliest context positions. This reduces the probability of the model reasoning into a tool call that performs a write operation. The RemediationAgent has no write tools registered, so a tool call to a write API would fail anyway — but the prompt constraint prevents the model from reasoning about write actions at all, keeping the output cleaner.

**Why QualityAgent has no tools**

A QualityAgent with tools would be able to re-query data sources to resolve ambiguities, but this adds latency and complexity. The current design treats quality review as a pure reasoning task: the evidence has already been gathered; the QualityAgent only synthesises and judges. If additional evidence is needed, the Orchestrator should re-invoke the Triage or ThreatIntel agents with a more specific task.
