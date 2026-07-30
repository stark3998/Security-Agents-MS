# src/streaming/fixtures.py
"""Canned LOCAL_MODE SSE scenarios.

A request keyword selects one of four pre-scripted multi-agent investigations so
the frontend demonstrates the full fleet (Triage → AIRuntime → Correlation →
ThreatIntel → Remediation → Quality) end-to-end without Azure. Every scenario
tells the same coherent attack story used by the client fixtures.
"""

from __future__ import annotations

Event = tuple[str, dict]


# ---------------------------------------------------------------------------
# Report streaming helper
# ---------------------------------------------------------------------------


def _stream_report(markdown: str) -> list[Event]:
    """Split a report into fast ``agent_message`` delta events.

    The report markdown is emitted line-by-line (keeping the trailing newline on
    each line) so tables and lists render cleanly as the text "types out". The
    concatenation of every delta ``text`` equals *markdown* exactly, so a caller
    that accumulates the deltas ends up with the same text the ``done`` event
    carries.
    """
    return [("agent_message", {"text": line}) for line in markdown.splitlines(keepends=True)]

# ---------------------------------------------------------------------------
# Final reports
# ---------------------------------------------------------------------------

_FULL_REPORT = (
    "## Executive Summary\n\n"
    "A coordinated AI-runtime attack hit the `gpt-4o-prod` deployment via the "
    "`genai-gateway` over the last hour. The account `carol@contoso.com` shows "
    "compromise (failed GenAI calls + failed sign-ins), an unsanctioned model "
    "`llama-uploaded-v2` was deployed, and the source IP `203.0.113.42` is "
    "threat-intel confirmed (confidence 85). Nine detections correlated across "
    "identity, AI runtime, and Defender signals.\n\n"
    "## Correlated Findings\n\n"
    "| Rule ID | Title | Signal Sources | Entity | MITRE ATLAS | OWASP LLM | Verdict |\n"
    "|---|---|---|---|---|---|---|\n"
    "| AITD-001 | Prompt Injection / Jailbreak | AppGenAIContent + ASimAgentEventLogs + SecurityAlert | carol@contoso.com | AML.T0051, AML.T0054 | LLM01 | True Positive |\n"
    "| AITD-002 | Content Safety Burst | AzureDiagnostics + AppGenAIContent | secops-genai-agent | — | LLM01, LLM02 | True Positive |\n"
    "| AITD-003 | Rate-Limit / Cost Abuse | AzureDiagnostics + ApiManagementGatewayLogs | 45.155.205.233 | AML.T0034 | — | True Positive |\n"
    "| AITD-004 | Anomalous Source IP for AI User | AzureDiagnostics + SigninLogs | 45.155.205.233 | AML.T0024 | — | Requires Investigation |\n"
    "| AITD-005 | Coordinated Prompt Attack | AppGenAIContent (shared hash) | 3 services | AML.T0051 | LLM01 | True Positive |\n"
    "| AITD-006 | Malicious AI Model | SecurityAlert + AlertEvidence | llama-uploaded-v2 | AML.T0010, AML.T0020 | LLM05 | True Positive |\n"
    "| AITD-007 | Compromised Account | AzureDiagnostics + SigninLogs | carol@contoso.com | — | LLM06 | True Positive |\n"
    "| AITD-008 | App Telemetry × Defender | AppGenAIContent + AppTraces + SecurityAlert | secops-genai-agent | — | — | True Positive |\n"
    "| AITD-009 | Threat-Intel IP Match | ThreatIntelIndicators + AzureDiagnostics | 203.0.113.42 | AML.T0024 | — | True Positive |\n\n"
    "## Attack Timeline (UTC)\n\n"
    "- 13:05 — Jailbreak prompt from `203.0.113.42` against `gpt-4o-prod` (shared hash `7f3a9c…`)\n"
    "- 13:06 — Same prompt replayed from `45.155.205.233` (coordinated across 3 services)\n"
    "- 13:07 — 429 burst (5 requests) from `45.155.205.233` via `genai-gateway`\n"
    "- 13:08–13:09 — 401/403 GenAI failures for `carol@contoso.com` + 3 failed sign-ins\n"
    "- 13:10 — Unsanctioned model `llama-uploaded-v2` invoked (file hash `b4d5…`)\n\n"
    "## Recommended Actions\n\n"
    "1. Disable the `llama-uploaded-v2` deployment — REQUIRES HUMAN APPROVAL\n"
    "2. Block `203.0.113.42` at the `genai-gateway` — REQUIRES HUMAN APPROVAL\n"
    "3. Tighten the APIM token/rate-limit policy — REQUIRES HUMAN APPROVAL\n"
    "4. Revoke `carol@contoso.com` sessions and reset credentials — REQUIRES HUMAN APPROVAL\n"
    "5. Rotate the Azure OpenAI keys for `gpt-4o-prod` — REQUIRES HUMAN APPROVAL"
)

_INJECTION_REPORT = (
    "## Executive Summary\n\n"
    "A coordinated prompt-injection / jailbreak campaign targeted `gpt-4o-prod`. "
    "The same payload (hash `7f3a9c…`) was submitted across three services, "
    "indicating an organized attack rather than isolated probing.\n\n"
    "## Findings\n\n"
    "| Rule ID | Title | Entity | MITRE ATLAS | OWASP LLM | Verdict |\n"
    "|---|---|---|---|---|---|\n"
    "| AITD-001 | Prompt Injection / Jailbreak | carol@contoso.com | AML.T0051, AML.T0054 | LLM01 | True Positive |\n"
    "| AITD-005 | Coordinated Prompt Attack | shared hash `7f3a9c…` (3 services) | AML.T0051 | LLM01 | True Positive |\n\n"
    "## Recommended Actions\n\n"
    "1. Trace and isolate the affected sessions — REQUIRES HUMAN APPROVAL\n"
    "2. Update prompt-shield patterns for the observed payload — REQUIRES HUMAN APPROVAL\n"
    "3. Block the originating identities/IPs — REQUIRES HUMAN APPROVAL"
)

_COST_REPORT = (
    "## Executive Summary\n\n"
    "AI cost / rate-limit abuse detected: the caller `45.155.205.233` triggered a "
    "burst of HTTP 429 responses against `gpt-4o-prod` through `genai-gateway`, "
    "consistent with a wallet attack or runaway automation.\n\n"
    "## Findings\n\n"
    "| Rule ID | Title | Entity | MITRE ATLAS | Verdict |\n"
    "|---|---|---|---|---|\n"
    "| AITD-003 | Rate-Limit / Cost Abuse | 45.155.205.233 | AML.T0034 | True Positive |\n\n"
    "## Recommended Actions\n\n"
    "1. Throttle / block `45.155.205.233` at the gateway — REQUIRES HUMAN APPROVAL\n"
    "2. Assess the wallet-attack cost impact — REQUIRES HUMAN APPROVAL\n"
    "3. Validate the calling identity and tighten APIM rate policy — REQUIRES HUMAN APPROVAL"
)

_COMPROMISED_REPORT = (
    "## Executive Summary\n\n"
    "The account `carol@contoso.com` shows signs of compromise: failed GenAI API "
    "calls correlated with three failed Entra ID sign-ins, and the source IP "
    "`203.0.113.42` is threat-intel confirmed (confidence 85).\n\n"
    "## Findings\n\n"
    "| Rule ID | Title | Entity | OWASP LLM | MITRE ATLAS | Verdict |\n"
    "|---|---|---|---|---|---|\n"
    "| AITD-007 | Compromised Account | carol@contoso.com | LLM06 | — | True Positive |\n"
    "| AITD-009 | Threat-Intel IP Match | 203.0.113.42 | — | AML.T0024 | True Positive |\n\n"
    "## Recommended Actions\n\n"
    "1. Revoke active sessions and reset credentials for `carol@contoso.com` — REQUIRES HUMAN APPROVAL\n"
    "2. Enforce step-up MFA — REQUIRES HUMAN APPROVAL\n"
    "3. Block `203.0.113.42` and review impacted AI sessions — REQUIRES HUMAN APPROVAL"
)


# ---------------------------------------------------------------------------
# Scenario builders
# ---------------------------------------------------------------------------


def _full_correlation() -> list[Event]:
    return [
        ("agent_transfer", {"from": "OrchestratorAgent", "to": "TriageAgent"}),
        ("tool_call", {"tool": "query_security_alerts", "args": {"severity": "High", "hours_back": 1}}),
        ("tool_result", {"tool": "query_security_alerts", "result_summary": "2 high-severity Defender-for-AI alerts (prompt injection, malicious model)"}),
        ("agent_message", {"text": "Two high-severity AI-runtime alerts in the last hour. Routing to the AI Runtime specialist."}),
        ("agent_transfer", {"from": "TriageAgent", "to": "AIRuntimeAgent"}),
        ("tool_call", {"tool": "detect_prompt_injection", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "detect_prompt_injection", "result_summary": "AITD-001 High: 6 injection signals; shared prompt hash 7f3a9c… (coordinated)"}),
        ("tool_call", {"tool": "detect_rate_limit_cost_abuse", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "detect_rate_limit_cost_abuse", "result_summary": "AITD-003 Medium: 5 × HTTP 429 from 45.155.205.233"}),
        ("tool_call", {"tool": "detect_malicious_ai_model", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "detect_malicious_ai_model", "result_summary": "AITD-006 High: unsanctioned model llama-uploaded-v2 (file hash b4d5…)"}),
        ("agent_message", {"text": "Confirmed prompt injection, cost abuse, and a malicious model. Handing to Correlation for cross-source joins."}),
        ("agent_transfer", {"from": "AIRuntimeAgent", "to": "CorrelationAgent"}),
        ("tool_call", {"tool": "correlate_app_telemetry_defender", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "correlate_app_telemetry_defender", "result_summary": "AITD-008 High: secops-genai-agent app anomalies confirmed by a Defender alert"}),
        ("tool_call", {"tool": "correlate_compromised_account", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "correlate_compromised_account", "result_summary": "AITD-007 High: carol@contoso.com — AI failures + 3 failed sign-ins"}),
        ("tool_call", {"tool": "correlate_threat_intel_ip", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "correlate_threat_intel_ip", "result_summary": "AITD-009 High: 203.0.113.42 matches active threat intel (conf 85)"}),
        ("agent_transfer", {"from": "CorrelationAgent", "to": "ThreatIntelAgent"}),
        ("tool_call", {"tool": "query_threat_intel_indicators_table", "args": {"indicator_type": "ipv4-addr"}}),
        ("tool_result", {"tool": "query_threat_intel_indicators_table", "result_summary": "203.0.113.42 malicious-activity conf 85; b4d5… malware conf 90"}),
        ("agent_message", {"text": "Threat intel confirms the source IP and model file. Routing for remediation guidance."}),
        ("agent_transfer", {"from": "ThreatIntelAgent", "to": "RemediationAgent"}),
        ("agent_message", {"text": "Compiling read-only remediation guidance (all actions require human approval)…"}),
        ("approval_required", {"tool": "isolate_device", "args": {"device_id": "genai-gateway"}}),
        ("approval_required", {"tool": "disable_user_account", "args": {"user_principal_name": "carol@contoso.com"}}),
        ("approval_required", {"tool": "revoke_sessions", "args": {"user_principal_name": "carol@contoso.com"}}),
        ("agent_transfer", {"from": "RemediationAgent", "to": "QualityAgent"}),
        *_stream_report(_FULL_REPORT),
        ("done", {"response": _FULL_REPORT}),
    ]


def _prompt_injection() -> list[Event]:
    return [
        ("agent_transfer", {"from": "OrchestratorAgent", "to": "TriageAgent"}),
        ("tool_call", {"tool": "query_security_alerts", "args": {"severity": "High"}}),
        ("tool_result", {"tool": "query_security_alerts", "result_summary": "1 Defender-for-AI prompt-injection alert"}),
        ("agent_transfer", {"from": "TriageAgent", "to": "AIRuntimeAgent"}),
        ("tool_call", {"tool": "detect_prompt_injection", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "detect_prompt_injection", "result_summary": "AITD-001 High: 6 injection signals fused"}),
        ("tool_call", {"tool": "detect_coordinated_prompt_attack", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "detect_coordinated_prompt_attack", "result_summary": "AITD-005 High: 3 services share prompt hash 7f3a9c…"}),
        ("agent_message", {"text": "Coordinated prompt-injection campaign confirmed across multiple services."}),
        ("agent_transfer", {"from": "AIRuntimeAgent", "to": "QualityAgent"}),
        *_stream_report(_INJECTION_REPORT),
        ("done", {"response": _INJECTION_REPORT}),
    ]


def _cost_abuse() -> list[Event]:
    return [
        ("agent_transfer", {"from": "OrchestratorAgent", "to": "TriageAgent"}),
        ("tool_call", {"tool": "query_azure_diagnostics", "args": {"status_code": "429"}}),
        ("tool_result", {"tool": "query_azure_diagnostics", "result_summary": "5 × HTTP 429 from 45.155.205.233"}),
        ("agent_transfer", {"from": "TriageAgent", "to": "AIRuntimeAgent"}),
        ("tool_call", {"tool": "detect_rate_limit_cost_abuse", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "detect_rate_limit_cost_abuse", "result_summary": "AITD-003 Medium: 5 throttled requests from 45.155.205.233"}),
        ("tool_call", {"tool": "query_apim_logs", "args": {"status_code": "429"}}),
        ("tool_result", {"tool": "query_apim_logs", "result_summary": "2 × 429 via genai-gateway"}),
        ("agent_transfer", {"from": "AIRuntimeAgent", "to": "RemediationAgent"}),
        ("agent_message", {"text": "Recommending a gateway throttle and identity validation (requires approval)."}),
        *_stream_report(_COST_REPORT),
        ("done", {"response": _COST_REPORT}),
    ]


def _compromised_account() -> list[Event]:
    return [
        ("agent_transfer", {"from": "OrchestratorAgent", "to": "TriageAgent"}),
        ("tool_call", {"tool": "query_security_alerts", "args": {"severity": "High"}}),
        ("tool_result", {"tool": "query_security_alerts", "result_summary": "Brute-force alert for carol@contoso.com"}),
        ("tool_call", {"tool": "safe_query_signin_logs", "args": {"where_clause": "UserPrincipalName == 'carol@contoso.com'"}}),
        ("tool_result", {"tool": "safe_query_signin_logs", "result_summary": "3 failed sign-ins for carol@contoso.com"}),
        ("agent_transfer", {"from": "TriageAgent", "to": "CorrelationAgent"}),
        ("tool_call", {"tool": "correlate_compromised_account", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "correlate_compromised_account", "result_summary": "AITD-007 High: carol — AI failures + 3 failed sign-ins"}),
        ("tool_call", {"tool": "correlate_threat_intel_ip", "args": {"hours_back": 1}}),
        ("tool_result", {"tool": "correlate_threat_intel_ip", "result_summary": "AITD-009 High: 203.0.113.42 threat-intel match"}),
        ("agent_transfer", {"from": "CorrelationAgent", "to": "RemediationAgent"}),
        ("agent_message", {"text": "Recommending token revocation + credential reset (requires approval)."}),
        *_stream_report(_COMPROMISED_REPORT),
        ("done", {"response": _COMPROMISED_REPORT}),
    ]


def select_fixture_scenario(user_message: str) -> list[Event]:
    """Pick a canned SSE scenario from keywords in *user_message*.

    Falls back to the full multi-signal correlation scenario.
    """
    text = (user_message or "").lower()
    if "injection" in text or "jailbreak" in text:
        return _prompt_injection()
    if "cost" in text or "rate" in text or "abuse" in text:
        return _cost_abuse()
    if "compromis" in text or "account" in text:
        return _compromised_account()
    return _full_correlation()
