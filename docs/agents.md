# Agent Guide

This document covers each of the five agents in detail: their purpose, registered tools, decision logic, output format, and when they hand off. It also explains how to add a new agent and the reasoning behind the prompt structures.

---

## OrchestratorAgent

**Prompt file:** `backend/src/prompts/orchestrator.md`

**Purpose:** Receives all user requests, classifies the investigation type, delegates to specialist agents in the right sequence, and synthesises their outputs into a final report.

### Registered Tools

| Tool (function name) | What it does |
|---|---|
| `call_triage_agent(task: str)` | Creates a Foundry thread for TriageAgent, posts `task`, runs to completion, returns the final agent message text |
| `call_threat_intel_agent(task: str)` | Same pattern, targets ThreatIntelAgent |
| `call_remediation_agent(task: str)` | Same pattern, targets RemediationAgent |
| `call_quality_agent(task: str)` | Same pattern, targets QualityAgent |

These are closures defined in `AgentRegistry._build_routing_tools()`. They capture the sub-agent IDs at startup. Each closure calls `_run_sub_agent(foundry, agent_id, task)`, which uses `asyncio.to_thread` to run the synchronous SDK calls without blocking the event loop.

### Decision Logic

The Orchestrator's prompt specifies explicit routing rules:

```
"pull alerts", "hunt alerts", "check for threats"
  -> TriageAgent first, then ThreatIntelAgent, then QualityAgent

"investigate [alert/case/IP]"
  -> TriageAgent (with target), then ThreatIntelAgent

"remediation for..." or "what should I do about..."
  -> RemediationAgent

"review/polish/improve report"
  -> QualityAgent only
```

For a full investigation request, the pipeline is: `Triage → ThreatIntel → Remediation → Quality`. For targeted queries, the Orchestrator may skip some agents.

### Output Format

The Orchestrator synthesises all sub-agent responses into a single Markdown report:

```markdown
## Executive Summary
2-3 sentences summarising the security posture finding.

## Findings

| Alert ID | Severity | Description | Affected User/Host | Verdict |
|---|---|---|---|---|
| ... | ... | ... | ... | ... |

## Recommended Actions
1. Action item — REQUIRES HUMAN APPROVAL
2. Action item — REQUIRES HUMAN APPROVAL
```

### Handoff Conditions

The Orchestrator calls sub-agents synchronously (one at a time, passing output as input to the next). It does not call agents in parallel. The final response is only emitted once all necessary sub-agents have completed and the report has been synthesised.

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

TriageAgent returns its Markdown table to the Orchestrator. The Orchestrator passes this output (as the `task` string) to ThreatIntelAgent.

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

None. The RemediationAgent has no tools registered. It reasons purely over the text it receives.

From `registry.py`:
```python
remediation_tools: list = []  # read-only advisor — no tools needed
```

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

None. Pure LLM reasoning over received text.

From `registry.py`:
```python
quality_tools: list = []
```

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

### Step 2: Register tools in `registry.py`

In `AgentRegistry.initialize()`, import your tool functions and add them to a `{name}_tools` list:

```python
from ..tools.my_new_tools import my_tool_function, another_tool

new_agent_tools = [my_tool_function, another_tool]
new_agent_id = await self._create_agent("my_new_agent", new_agent_tools)
```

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

### Step 4: Add a routing tool to the Orchestrator

In `_build_routing_tools()`, add a new closure:

```python
async def call_my_new_agent(task: str) -> str:
    """Delegate [description] to the MyNewAgent.

    task: the investigation request as a plain-English string.
    """
    return await _run_sub_agent(foundry, new_agent_id, task)
```

Add it to the returned list.

### Step 5: Update the Orchestrator prompt

Add the new agent to the specialist list in `backend/src/prompts/orchestrator.md` and add a routing rule:

```markdown
- **MyNewAgent**: [purpose description]

## Routing Rules
- "[trigger phrase]" -> call MyNewAgent
```

### Step 6: Test

In LOCAL_MODE, the agent will get a mock ID and won't contact Azure. Write a unit test in `backend/tests/test_tools.py` following the pattern in existing tests, mocking the client singleton.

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
