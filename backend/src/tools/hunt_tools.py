# src/tools/hunt_tools.py
"""Hypothesis-driven threat hunt tools — the "thinking layer" for the HuntAgent.

These tools drive the iterative hunt loop: generating the next hypothesis to test,
evaluating collected evidence against it, and producing a final Markdown report
when the hunt concludes. Deterministic signal tools (detect_*, correlate_*,
query_*) gather evidence; these tools provide the LLM reasoning layer.

In LOCAL_MODE they return canned fixtures so the full hunt loop can be exercised
without any Azure connection.
"""

from __future__ import annotations

import json
import logging

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module globals — injected by init_hunt_tools() at startup
# ---------------------------------------------------------------------------

_foundry_client = None  # type: ignore[assignment]
_local_mode: bool = True

# ---------------------------------------------------------------------------
# Canned LOCAL_MODE responses
# ---------------------------------------------------------------------------

_CANNED_HYPOTHESIS = json.dumps(
    {
        "hypothesis": (
            "Threat actor carol@contoso.com is abusing Azure AI credentials from attacker "
            "IP 203.0.113.42 to exfiltrate data via prompt injection across multiple AI agents"
        ),
        "signals_to_query": [
            "detect_prompt_injection",
            "correlate_threat_intel_ip",
            "detect_service_principal_anomaly",
        ],
        "rationale": (
            "Multiple failed sign-ins from a threat-intel-confirmed IP correlate with "
            "jailbreak attempts across 3 AI services, suggesting a coordinated "
            "credential-abuse campaign"
        ),
    }
)

# Tool name sequences cycled across iterations when LLM inference is unavailable
_FALLBACK_TOOL_SETS: list[list[str]] = [
    ["detect_prompt_injection", "correlate_threat_intel_ip", "detect_service_principal_anomaly"],
    ["detect_bulk_export_anomaly", "detect_sensitive_prompt_exfil", "detect_content_safety_burst"],
    ["detect_oauth_consent_phishing", "correlate_compromised_account", "detect_model_registry_manipulation"],
    ["detect_rate_limit_cost_abuse", "detect_coordinated_prompt_attack", "correlate_app_telemetry_defender"],
    ["detect_token_replay_impossible_travel", "detect_malicious_ai_model", "detect_ai_resource_provisioning_anomaly"],
]


def _objective_fallback_hypothesis(objective: str, history_json: str) -> str:
    """Return a minimal objective-aware hypothesis dict when the LLM is unavailable."""
    try:
        history: list = json.loads(history_json)
    except (json.JSONDecodeError, ValueError):
        history = []
    idx = len(history) % len(_FALLBACK_TOOL_SETS)
    return json.dumps(
        {
            "hypothesis": f"Investigating potential threat activity related to: {objective}",
            "signals_to_query": _FALLBACK_TOOL_SETS[idx],
            "rationale": (
                f"Running detection sweep (iteration {len(history) + 1}) for objective: {objective}"
            ),
        }
    )

_CANNED_EVALUATION = json.dumps(
    {
        "verdict": "confirmed",
        "confidence": "High",
        "pivot_to": (
            "Investigate whether carol@contoso.com's OAuth consent to exfil-app-42 "
            "enabled external data exfiltration"
        ),
        "summary": (
            "AppGenAIContent shows 4 jailbreak attempts from attacker IP 203.0.113.42 "
            "across secops-genai-agent, hr-assistant-agent, and it-helpdesk-agent. "
            "SigninLogs confirm 3 failed authentications for carol@contoso.com from the "
            "same IP with high risk level. Hypothesis confirmed: coordinated "
            "credential-abuse campaign."
        ),
    }
)

_CANNED_REPORT_TEMPLATE = """\
## Hunt Report — Coordinated AI Credential Abuse Campaign

**Objective:** {objective}

### Executive Summary
A coordinated credential-abuse campaign was confirmed targeting Azure AI services at \
contoso.com. Threat actor from IP 203.0.113.42 (Defender TI: malicious-activity, \
confidence 85) performed jailbreak injection attacks across 3 AI agents while cycling \
stolen credentials for carol@contoso.com.

### Hypothesis Chain
| # | Hypothesis | Verdict | Confidence |
|---|---|---|---|
| 1 | Threat actor carol@contoso.com abusing AI credentials from 203.0.113.42 | Confirmed | High |
| 2 | OAuth consent to exfil-app-42 enabled external data exfiltration | Partial | Medium |

### Confirmed Findings
- AITD-001: Prompt Injection across 3 agents (secops-genai-agent, hr-assistant-agent, \
it-helpdesk-agent)
- AITD-009: Threat Intel IP 203.0.113.42 accessing AI endpoints
- AITD-007: Compromised account carol@contoso.com (3 failed sign-ins + AI failures)

### IOCs Discovered
| Type | Value |
|---|---|
| IP | 203.0.113.42 (TI-confirmed) |
| User | carol@contoso.com |
| PromptHash | 7f3a9c1b... |

### Recommended Actions — REQUIRES HUMAN APPROVAL
1. Revoke carol@contoso.com sessions and reset credentials
2. Block 203.0.113.42 at APIM gateway and NSG
3. Audit and revoke exfil-app-42 OAuth grant
4. Enable Prompt Shield on all AI agent endpoints
5. Review model registry for unauthorized llama-uploaded-v2 deployment
"""


# ---------------------------------------------------------------------------
# Init
# ---------------------------------------------------------------------------


def init_hunt_tools(foundry_client: object, local_mode: bool = True) -> None:
    """Inject the FoundryClient and local_mode flag at application startup."""
    global _foundry_client, _local_mode
    _foundry_client = foundry_client
    _local_mode = local_mode


# ---------------------------------------------------------------------------
# Hunt-loop tools
# ---------------------------------------------------------------------------


async def generate_hypothesis(objective: str, history_json: str = "[]") -> str:
    """Given a threat hunt objective and prior hypothesis history, generate the next
    hypothesis to test.

    history_json: JSON array of {"text": str, "verdict": str} for prior hypotheses.

    Returns JSON: {"hypothesis": str, "signals_to_query": [str], "rationale": str}

    Available signals: AppGenAIContent, AzureDiagnostics, ApiManagementGatewayLogs,
    SigninLogs, SecurityAlert, AppTraces, ThreatIntelIndicators, AuditLogs,
    ASimAgentEventLogs.
    """
    if _local_mode or _foundry_client is None:
        return _objective_fallback_hypothesis(objective, history_json)

    system = (
        "You are a SOC threat hunting analyst. Given a hunt objective and prior "
        "hypotheses, generate the next testable hypothesis. Return valid JSON only: "
        '{"hypothesis": str, "signals_to_query": [str], "rationale": str}\n\n'
        "signals_to_query must be function names from this list: "
        "detect_prompt_injection, detect_content_safety_burst, detect_rate_limit_cost_abuse, "
        "detect_coordinated_prompt_attack, detect_malicious_ai_model, "
        "detect_service_principal_anomaly, detect_oauth_consent_phishing, "
        "detect_token_replay_impossible_travel, detect_bulk_export_anomaly, "
        "detect_sensitive_prompt_exfil, detect_ai_resource_provisioning_anomaly, "
        "detect_subscription_privilege_escalation, detect_model_registry_manipulation, "
        "correlate_anomalous_source_ip, correlate_compromised_account, "
        "correlate_app_telemetry_defender, correlate_threat_intel_ip"
    )
    user = (
        f"Objective: {objective}\n\n"
        f"Prior hypotheses: {history_json}\n\n"
        "Generate the next hypothesis:"
    )
    result = await _foundry_client.complete(  # type: ignore[union-attr]
        [{"role": "system", "content": system}, {"role": "user", "content": user}]
    )
    return result or _objective_fallback_hypothesis(objective, history_json)


async def evaluate_hypothesis(hypothesis: str, evidence: str) -> str:
    """Evaluate whether collected evidence supports a hypothesis.

    hypothesis: the hypothesis text to evaluate.
    evidence: Markdown table or text from tool outputs gathered for this hypothesis.

    Returns JSON:
    {
        "verdict": "confirmed"|"denied"|"partial"|"insufficient",
        "confidence": "High"|"Medium"|"Low",
        "pivot_to": str,
        "summary": str
    }

    verdict: confirmed = strong evidence supports it; denied = contradicts it;
    partial = some evidence, not conclusive; insufficient = not enough data.
    pivot_to: next hypothesis to explore (empty string if concluding).
    """
    if _local_mode or _foundry_client is None:
        return _CANNED_EVALUATION

    system = (
        "You are a SOC threat hunting analyst. Evaluate whether the evidence supports "
        "the hypothesis. Return valid JSON only: "
        '{"verdict": "confirmed"|"denied"|"partial"|"insufficient", '
        '"confidence": "High"|"Medium"|"Low", "pivot_to": str, "summary": str}'
    )
    user = f"Hypothesis: {hypothesis}\n\nEvidence:\n{evidence}\n\nEvaluate:"
    result = await _foundry_client.complete(  # type: ignore[union-attr]
        [{"role": "system", "content": system}, {"role": "user", "content": user}]
    )
    return result or _CANNED_EVALUATION


async def conclude_hunt(session_json: str) -> str:
    """Produce a final Markdown hunt report from the completed session.

    session_json: JSON produced by HuntSession.to_json().

    Returns a Markdown report with sections: Executive Summary, Hypothesis Chain,
    Confirmed Findings, IOCs Discovered, Recommended Actions (all marked
    REQUIRES HUMAN APPROVAL).

    Preserves all MITRE ATLAS / ATT&CK / OWASP LLM / NIST AI RMF tags verbatim.
    """
    if _local_mode or _foundry_client is None:
        try:
            session_data = json.loads(session_json)
            objective = session_data.get("objective", "Unknown objective")
        except (json.JSONDecodeError, AttributeError, TypeError):
            objective = "Unknown objective"
        return _CANNED_REPORT_TEMPLATE.format(objective=objective)

    system = (
        "You are a SOC threat hunting analyst. Given a completed hunt session, produce "
        "a professional Markdown hunt report with sections: Executive Summary, "
        "Hypothesis Chain (table), Confirmed Findings, IOCs Discovered, Recommended "
        "Actions (all marked REQUIRES HUMAN APPROVAL). Preserve all MITRE ATLAS / "
        "ATT&CK tags verbatim."
    )
    user = f"Hunt session:\n{session_json}\n\nProduce the final hunt report:"
    result = await _foundry_client.complete(  # type: ignore[union-attr]
        [{"role": "system", "content": system}, {"role": "user", "content": user}]
    )
    return result or _CANNED_REPORT_TEMPLATE.format(objective=objective)
