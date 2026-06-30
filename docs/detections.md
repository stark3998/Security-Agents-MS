# Detection Catalog

This document is the central reference for the v2 multi-signal correlation and
AI-runtime threat detections (rule IDs `AITD-001` through `AITD-009`). It maps the
internal control **A_14** ("AI Threat Detection & Alerting") to the concrete rule
tools shipped by the AIRuntimeAgent and CorrelationAgent, documents every signal
each rule fuses, and records the graceful-degradation contract for projected
preview tables.

Each rule tool runs single-table KQL per signal and correlates, counts, and
thresholds in Python, so behaviour is identical in `LOCAL_MODE` (table-aware
fixtures) and against a real workspace. Every detection emits a uniform
[`CorrelationFinding`](#finding-schema) carrying MITRE ATLAS, OWASP LLM, and NIST
AI RMF tags that downstream agents preserve verbatim.

For where the signals come from (clients, tables, scopes), see
[data-sources.md](data-sources.md). For the agents that own these tools, see
[agents.md](agents.md). For the threat model, see [security.md](security.md).

---

## The 9 Detections

| Rule ID | Title | Agent | Signals Fused | Window | Threshold | MITRE ATLAS | OWASP LLM | NIST AI RMF | IR Playbook | GA? |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AITD-001 | Prompt Injection / Jailbreak | AIRuntime | AppGenAIContent + ASimAgentEventLogs* + Defender SecurityAlert | 10m | >=3 | AML.T0051, AML.T0054 | LLM01 | MEASURE 2.6, MANAGE 4.1 | Prompt Injection | Partial* |
| AITD-002 | Content Safety Burst | AIRuntime | AzureDiagnostics(4xx) + AppGenAIContent + ASimAgentEventLogs* | 1h | >=3 | — | LLM01, LLM02 | MEASURE 2.7 | Data Leakage | Partial* |
| AITD-003 | Rate-Limit / Cost Abuse | AIRuntime | AzureDiagnostics(429) + ApiManagementGatewayLogs(429) | 10m/caller | >=5 | AML.T0034 | — | MANAGE 2.1 | Model Access Control | Yes |
| AITD-004 | Anomalous Source IP for AI User | Correlation | AzureDiagnostics 7d baseline + SigninLogs risk | 7d | new IP | AML.T0024 | — | MEASURE 2.7 | Model Access Control | Yes |
| AITD-005 | Coordinated Prompt Attack | AIRuntime | AppGenAIContent SHA-256 prompt-hash | 1h | >=3 services OR >=5 agents | AML.T0051 | LLM01 | MEASURE 2.6 | Prompt Injection | Yes |
| AITD-006 | Malicious AI Model | AIRuntime | Defender SecurityAlert + AlertEvidence + AADAgentRiskEvents* | 1h | any | AML.T0020, AML.T0010 | LLM05 | MAP 1.1, MANAGE 4.1 | Model Access Control | Partial* |
| AITD-007 | Compromised Account | Correlation | AzureDiagnostics/AppGenAI failures + ASimAgentEventLogs* + SigninLogs failed sign-ins | 1h | AI failure AND >=3 failed sign-ins | — | LLM06 | MANAGE 4.1 | Agent Hijacking | Partial* |
| AITD-008 | App Telemetry x Defender | Correlation | AppGenAIContent + AppTraces + Defender SecurityAlert | 1h | entity in both | (from alert) | — | MEASURE 2.6, MANAGE 4.1 | Multi | Yes |
| AITD-009 | Threat Intel IP Correlation | Correlation | ThreatIntelIndicators + AzureDiagnostics + AppTraces | 14d | any TI IP | AML.T0024 | — | MEASURE 2.7, MANAGE 2.1 | Model Access Control | Yes |

`*` marks rules with one signal arm sourced from a projected/preview table that is
not yet GA. Those arms degrade gracefully: the arm is skipped, the finding is
marked degraded, confidence is capped at Medium, and a caveat is surfaced — the
detection still fires on its GA signals. See
[Projected / Preview Tables](#projected--preview-tables-not-ga).

---

## Per-Rule Reference

### AITD-001 — Prompt Injection / Jailbreak

- **Tool:** `detect_prompt_injection` (AIRuntimeAgent)
- **Fuses:** `AppGenAIContent` prompt traces matched against an injection-phrase
  allow-list, projected `ASimAgentEventLogs` agent events (`EventType` of
  `promptinjection` / `jailbreak`), and Defender-for-AI `SecurityAlert` rows in
  category `PromptInjection`.
- **Threshold:** fires when the combined attempt count across all three arms is
  `>= 3` within the 10-minute window (`hours_back` caps the lookback).
- **Degrade behaviour:** if `ASimAgentEventLogs` is unavailable, the agent-event
  arm is skipped, a caveat is added, the finding is marked `degraded`, and
  confidence is capped at Medium. GA signals (`AppGenAIContent`, `SecurityAlert`)
  still fire the rule.

### AITD-002 — Content Safety Burst

- **Tool:** `detect_content_safety_burst` (AIRuntimeAgent)
- **Fuses:** `AzureDiagnostics` Cognitive Services `content_filter` blocks (4xx),
  flagged `AppGenAIContent` outputs (`ContentSafetyFlag`), and projected
  `ASimAgentEventLogs` safety/failure events.
- **Threshold:** fires at `>= 3` violations across the arms within 1 hour.
- **Degrade behaviour:** if `ASimAgentEventLogs` is unavailable, its arm is
  skipped, the finding is marked degraded with a caveat, and confidence is capped
  at Medium. GA signals still fire the rule.

### AITD-003 — Rate-Limit / Cost Abuse

- **Tool:** `detect_rate_limit_cost_abuse` (AIRuntimeAgent)
- **Fuses:** HTTP 429 counts per caller across `AzureDiagnostics`
  (`httpStatusCode_d == 429`) and `ApiManagementGatewayLogs`
  (`ResponseCode == 429`).
- **Threshold:** fires when a single caller exceeds `>= 5` throttled requests in
  the window (cost-harvesting / wallet attack / DoS). One finding per abusive
  caller.
- **Degrade behaviour:** both arms are GA — no preview dependency.

### AITD-004 — Anomalous Source IP for AI User

- **Tool:** `correlate_anomalous_source_ip` (CorrelationAgent)
- **Fuses:** recent `AzureDiagnostics` caller IPs against a 7-day `SigninLogs`
  successful-sign-in baseline per user, enriched with
  `RiskLevelDuringSignIn`.
- **Threshold:** fires for any caller IP not present in the user's
  successful-sign-in baseline (new IP). Severity escalates to High when the
  sign-in risk for that user/IP is medium or high.
- **Degrade behaviour:** both arms are GA — no preview dependency.

### AITD-005 — Coordinated Prompt Attack

- **Tool:** `detect_coordinated_prompt_attack` (AIRuntimeAgent)
- **Fuses:** `AppGenAIContent` rows grouped by SHA-256 `PromptHash` — a single
  payload fan-out across distinct services and agents.
- **Threshold:** fires when one prompt hash spans `>= 3` distinct services OR
  `>= 5` distinct agents within 1 hour. One finding per offending hash.
- **Degrade behaviour:** single GA signal — no preview dependency.

### AITD-006 — Malicious AI Model

- **Tool:** `detect_malicious_ai_model` (AIRuntimeAgent)
- **Fuses:** Defender `SecurityAlert` rows in category `MaliciousModel`, their
  `AlertEvidence` (model file SHA-256), and projected `AADAgentRiskEvents`
  (agent risk level medium/high).
- **Threshold:** fires on any model-integrity alert (threshold 1).
- **Degrade behaviour:** if `AADAgentRiskEvents` is unavailable, the agent-risk
  arm is skipped, the finding is marked degraded with a caveat, and confidence is
  capped at Medium. The Defender alert + evidence arms still fire the rule.

### AITD-007 — Compromised Account

- **Tool:** `correlate_compromised_account` (CorrelationAgent)
- **Fuses:** AI-service failures (`AzureDiagnostics` `httpStatusCode_d >= 400`
  plus projected `ASimAgentEventLogs` failure events) correlated with
  `SigninLogs` failed sign-ins for the same user.
- **Threshold:** fires per user with `>= 1` AI failure AND `>= 3` failed
  sign-ins within 1 hour.
- **Degrade behaviour:** if `ASimAgentEventLogs` is unavailable, the agent-failure
  arm is skipped, the finding is marked degraded with a caveat, and confidence is
  capped at Medium. The `AzureDiagnostics` + `SigninLogs` arms still fire the rule.

### AITD-008 — App Telemetry x Defender

- **Tool:** `correlate_app_telemetry_defender` (CorrelationAgent)
- **Fuses:** app-level AI anomalies (`AppGenAIContent` + `AppTraces` entities)
  confirmed by a Defender `SecurityAlert` for the same entity. Dual confirmation
  across app + platform sharply reduces false positives.
- **Threshold:** fires when an entity surfaced by app telemetry also appears in a
  Defender alert (entity in both). MITRE ATLAS techniques are taken from the
  matching alert's `Techniques` field.
- **Degrade behaviour:** all arms are GA — no preview dependency.

### AITD-009 — Threat Intel IP Correlation

- **Tool:** `correlate_threat_intel_ip` (CorrelationAgent)
- **Fuses:** active `ThreatIntelIndicators` (IPv4 observables) matched against
  caller IPs in `AzureDiagnostics` and `AppTraces`.
- **Threshold:** fires when any known-malicious TI IP contacts an Azure AI
  endpoint (threshold 1), attaching the TI confidence and threat type. Lookback
  is 14 days for TI validity.
- **Degrade behaviour:** all arms are GA — no preview dependency.

---

## Projected / Preview Tables (not GA)

Three tables are projected/preview signal sources that are **not yet GA**. They
are gated behind the `AI_RUNTIME_PREVIEW_TABLES_ENABLED` setting and probed at
query time via `LogAnalyticsClient.table_exists()`.

| Table | Used by | Carries |
| --- | --- | --- |
| `ASimAgentEventLogs` | AITD-001, AITD-002, AITD-007 | Normalised agent runtime events (`EventType`, `EventErrorDetails`, `SrcAgentName`, `ActorUsername`, `SrcIpAddr`, `ModelName`) |
| `AADAgentRiskEvents` | AITD-006 | Entra agent risk events (`AgentDisplayName`, `RiskLevel`, `RiskEvidence`) |
| `AADRiskyAgents` | (reserved / fixture-backed) | Risky-agent summaries (`AgentDisplayName`, `RiskLevel`, `RiskState`, `RiskDetail`) |

### Graceful-degradation contract

When a preview table is disabled (`AI_RUNTIME_PREVIEW_TABLES_ENABLED=false`) or
absent from the workspace, the rule tool:

1. **Skips that arm** — `_preview_rows()` returns `([], available=False)` instead
   of raising.
2. **Marks the finding degraded** — `CorrelationFinding.degraded = True`.
3. **Caps confidence at Medium** — `_confidence()` never returns High for a
   degraded finding.
4. **Surfaces a caveat** — a human-readable note is appended to
   `data_caveats` (rendered as a `> Data caveats: …` blockquote) explaining which
   arm was skipped.
5. **Still fires on GA signals** — the GA arms of the rule are evaluated and the
   detection fires if its threshold is met without the preview signal.

In `LOCAL_MODE`, preview tables count as present only when the preview flag is
enabled, so the same skip/degrade path is exercised by tests and demos.

---

## Finding Schema

Every detection maps its correlated rows into one or more `CorrelationFinding`
dataclass instances (`backend/src/tools/formatting.py`). `format_findings()`
renders a summary table plus per-finding detail; the tags are what downstream
agents must preserve verbatim.

| Field | Type | Description |
| --- | --- | --- |
| `rule_id` | `str` | Rule identifier, e.g. `AITD-001` |
| `title` | `str` | Human-readable detection title |
| `severity` | `str` | `High` / `Medium` / `Low` |
| `signals_fused` | `list[str]` | Source tables/feeds that contributed (e.g. `AppGenAIContent`, `SecurityAlert`) |
| `entities` | `dict[str, str \| None]` | Affected entities: `user`, `ip`, `model`, `agent`, `session`, `prompt_sha256` |
| `attempt_count` | `int` | Observed count of correlated events |
| `threshold` | `int` | Threshold that fired the rule |
| `window` | `str` | Detection window, e.g. `10m`, `1h`, `7d`, `14d` |
| `mitre_atlas` | `list[str]` | MITRE ATLAS technique IDs |
| `owasp_llm` | `list[str]` | OWASP LLM Top 10 IDs |
| `nist_ai_rmf` | `list[str]` | NIST AI RMF function references |
| `ir_playbook` | `str` | Incident-response playbook name |
| `recommended_action` | `str` | Advisory action, always ending `— REQUIRES HUMAN APPROVAL` |
| `confidence` | `str` | `High` / `Medium` / `Low` (capped at Medium when degraded) |
| `degraded` | `bool` | True when a preview signal arm was skipped |
| `data_caveats` | `list[str]` | Notes explaining any skipped arms |

The dataclass is `frozen=True`, so findings are immutable once produced. Two
rendering helpers accompany it: `rows_to_markdown()` formats raw single-table
reader output, and `format_findings()` renders the structured correlation
findings. Both share `_md_cell()` escaping. Narrow user/agent inputs interpolated
into KQL string literals are validated by `_sanitize_literal()` against per-kind
allow-lists (`upn`, `ip`, `sha256`, `status`, `generic`).

---

## Canonical Standard References

The technique and control IDs used across these detections, with canonical
sources.

### MITRE ATLAS techniques

| ID | Used by |
| --- | --- |
| AML.T0010 | AITD-006 |
| AML.T0020 | AITD-006 |
| AML.T0024 | AITD-004, AITD-009 |
| AML.T0034 | AITD-003 |
| AML.T0051 | AITD-001, AITD-005 |
| AML.T0054 | AITD-001 |

Reference: <https://atlas.mitre.org>

### OWASP LLM Top 10 (2025)

| ID | Used by |
| --- | --- |
| LLM01 | AITD-001, AITD-002, AITD-005 |
| LLM02 | AITD-002 |
| LLM05 | AITD-006 |
| LLM06 | AITD-007 |

Reference: <https://genai.owasp.org/llm-top-10/>

### NIST AI RMF function references

| Reference | Used by |
| --- | --- |
| MAP 1.1 | AITD-006 |
| MEASURE 2.6 | AITD-001, AITD-005, AITD-008 |
| MEASURE 2.7 | AITD-002, AITD-004, AITD-009 |
| MANAGE 2.1 | AITD-003, AITD-009 |
| MANAGE 4.1 | AITD-001, AITD-006, AITD-007, AITD-008 |

Reference: <https://www.nist.gov/itl/ai-risk-management-framework>
