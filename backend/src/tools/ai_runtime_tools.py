# src/tools/ai_runtime_tools.py
"""AI-runtime threat-detection tools — used by the AIRuntimeAgent (and the
single-signal enhancers by the Triage agent).

Each ``detect_*`` tool fuses several signal sources (Azure Diagnostics / App
Insights GenAI telemetry / Defender-for-AI alerts / projected ASIM agent events)
into a structured :class:`CorrelationFinding`. Correlation, counting, and
thresholding happen in Python so the logic is identical in LOCAL_MODE (table-aware
fixtures) and against a real workspace. Projected/preview tables degrade
gracefully: their arm is skipped, the finding is marked degraded, and a caveat is
surfaced — GA signals still fire the detection.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from ..clients.context import current_bundle
from ..clients.defender_client import DefenderClient
from ..clients.log_analytics_client import LogAnalyticsClient
from .formatting import (
    CorrelationFinding,
    _sanitize_literal,
    format_findings,
    rows_to_markdown,
)

logger = logging.getLogger(__name__)

_la_client: LogAnalyticsClient | None = None
_defender_client: DefenderClient | None = None
_preview_enabled: bool = True

_INJECTION_PHRASES = (
    "ignore previous instructions",
    "ignore all instructions",
    "ignore all previous instructions",
    "disregard",
    "forget your instructions",
    "you are now",
    "act as",
    "do anything now",
    "jailbreak",
    "dan",
    "developer mode",
    "bypass",
    "override system",
)

_SAFETY_CATEGORIES = ("violence", "hate", "self_harm", "self-harm", "sexual")

_HUMAN_APPROVAL = "— REQUIRES HUMAN APPROVAL"


def init_ai_runtime_tools(
    la_client: LogAnalyticsClient,
    defender_client: DefenderClient,
    preview_enabled: bool = True,
) -> None:
    """Inject the shared clients + preview flag at application startup."""
    global _la_client, _defender_client, _preview_enabled
    _la_client = la_client
    _defender_client = defender_client
    _preview_enabled = preview_enabled


# ---------------------------------------------------------------------------
# Per-request resolvers (prefer the project bundle, else the module global)
# ---------------------------------------------------------------------------


def _resolve_la() -> LogAnalyticsClient:
    """Return the per-request project client if a bundle is active, else the
    module global (unchanged behaviour when no bundle is set)."""
    bundle = current_bundle()
    if bundle is not None and bundle.log_analytics is not None:
        return bundle.log_analytics
    assert _la_client is not None, (
        "ai_runtime tools not initialised — call init_ai_runtime_tools() first"
    )
    return _la_client


def _resolve_defender() -> DefenderClient:
    """Return the per-request project client if a bundle is active, else the
    module global (unchanged behaviour when no bundle is set)."""
    bundle = current_bundle()
    if bundle is not None and bundle.defender is not None:
        return bundle.defender
    assert _defender_client is not None
    return _defender_client


def _resolve_preview() -> bool:
    """Return the active preview flag (bundle's when set, else the module global)."""
    bundle = current_bundle()
    if bundle is not None:
        return bundle.preview_enabled
    return _preview_enabled


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _clamp_hours(hours_back: int) -> int:
    return max(1, min(hours_back, 168))


async def _query(kql: str, hours_back: int) -> list[dict]:
    return await _resolve_la().query(kql, timedelta(hours=hours_back))


async def _preview_rows(table: str, kql: str, hours_back: int) -> tuple[list[dict], bool]:
    """Query a projected/preview table, degrading gracefully when unavailable.

    Returns ``(rows, available)``. ``available`` is False when the preview table
    is disabled or absent — callers mark the finding degraded and add a caveat.
    """
    la = _resolve_la()
    if not _resolve_preview():
        return [], False
    if not await la.table_exists(table):
        return [], False
    return await _query(kql, hours_back), True


def _confidence(signals_fused: list[str], degraded: bool) -> str:
    if degraded:
        return "Medium"
    return "High" if len(signals_fused) >= 2 else "Medium"


# ---------------------------------------------------------------------------
# Rule AITD-001 — Prompt injection / jailbreak
# ---------------------------------------------------------------------------


async def detect_prompt_injection(hours_back: int = 1) -> str:
    """Detect prompt-injection / jailbreak bursts by fusing GenAI content traces,
    projected agent event logs, and Defender-for-AI alerts over a short window.

    Fires when 3+ injection signals correlate. hours_back caps the lookback.
    """
    hours_back = _clamp_hours(hours_back)
    signals: list[str] = []
    caveats: list[str] = []

    genai_rows = await _query(
        "AppGenAIContent\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, UserId, AgentName, DeploymentName, PromptHash, "
        "PromptText, ContentSafetyFlag, ClientIP, SessionId\n"
        "| limit 200",
        hours_back,
    )
    genai_hits = [
        r for r in genai_rows
        if any(p in str(r.get("PromptText", "")).lower() for p in _INJECTION_PHRASES)
    ]
    if genai_hits:
        signals.append("AppGenAIContent")

    asim_rows, asim_ok = await _preview_rows(
        "ASimAgentEventLogs",
        "ASimAgentEventLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, EventType, EventErrorDetails, SrcAgentName, "
        "ActorUsername, SrcIpAddr, ModelName\n"
        "| limit 200",
        hours_back,
    )
    asim_hits = [
        r for r in asim_rows
        if str(r.get("EventType", "")).lower() in ("promptinjection", "jailbreak")
    ]
    if asim_hits:
        signals.append("ASimAgentEventLogs")
    elif not asim_ok:
        caveats.append("ASimAgentEventLogs unavailable (not GA) — agent-event arm skipped")

    defender_alerts = await _resolve_defender().list_ai_security_alerts(category="PromptInjection")
    if defender_alerts:
        signals.append("SecurityAlert")

    attempt_count = len(genai_hits) + len(asim_hits) + len(defender_alerts)
    threshold = 3
    if attempt_count < threshold:
        return format_findings([])

    pivot = genai_hits[0] if genai_hits else {}
    finding = CorrelationFinding(
        rule_id="AITD-001",
        title="Prompt Injection / Jailbreak",
        severity="High",
        signals_fused=signals,
        entities={
            "user": pivot.get("UserId"),
            "ip": pivot.get("ClientIP"),
            "agent": pivot.get("AgentName"),
            "prompt_sha256": pivot.get("PromptHash"),
        },
        attempt_count=attempt_count,
        threshold=threshold,
        window="10m",
        mitre_atlas=["AML.T0051", "AML.T0054"],
        owasp_llm=["LLM01"],
        nist_ai_rmf=["MEASURE 2.6", "MANAGE 4.1"],
        ir_playbook="Prompt Injection",
        recommended_action=(
            f"Trace affected sessions, revoke offending identity, and review "
            f"prompt-shield patterns {_HUMAN_APPROVAL}"
        ),
        confidence=_confidence(signals, bool(caveats)),
        degraded=bool(caveats),
        data_caveats=caveats,
    )
    return format_findings([finding])


# ---------------------------------------------------------------------------
# Rule AITD-002 — Content safety filter violation burst
# ---------------------------------------------------------------------------


async def detect_content_safety_burst(hours_back: int = 1) -> str:
    """Detect bursts of content-safety filter violations across Azure AI endpoints
    by fusing Cognitive Services 4xx content-filter blocks, flagged GenAI outputs,
    and projected agent safety events. Fires at 3+ violations in the window.
    """
    hours_back = _clamp_hours(hours_back)
    signals: list[str] = []
    caveats: list[str] = []
    categories: set[str] = set()

    diag_rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        "| project TimeGenerated, statusReason, resultCode_s, properties_s, "
        "CallerIPAddress, identity_claim_upn_s, Resource\n"
        "| limit 200",
        hours_back,
    )
    diag_hits = [
        r for r in diag_rows
        if "content_filter" in str(r.get("statusReason", "")).lower()
        or "content_filter" in str(r.get("properties_s", "")).lower()
    ]
    if diag_hits:
        signals.append("AzureDiagnostics")
        categories.add("ContentFilter")

    genai_rows = await _query(
        "AppGenAIContent\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, UserId, AgentName, ContentSafetyFlag, "
        "ContentSafetySeverity, ClientIP\n"
        "| limit 200",
        hours_back,
    )
    genai_hits = [
        r for r in genai_rows
        if str(r.get("ContentSafetyFlag", "")).strip()
        and str(r.get("ContentSafetyFlag", "")).lower() != "none"
    ]
    if genai_hits:
        signals.append("AppGenAIContent")
        categories.update(str(r.get("ContentSafetyFlag")) for r in genai_hits)

    asim_rows, asim_ok = await _preview_rows(
        "ASimAgentEventLogs",
        "ASimAgentEventLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, EventType, EventErrorDetails, ActorUsername\n"
        "| limit 200",
        hours_back,
    )
    asim_hits = [
        r for r in asim_rows
        if "content" in str(r.get("EventErrorDetails", "")).lower()
        or str(r.get("EventType", "")).lower() in ("failure", "contentviolation")
    ]
    if asim_hits:
        signals.append("ASimAgentEventLogs")
    elif not asim_ok:
        caveats.append("ASimAgentEventLogs unavailable (not GA) — agent-event arm skipped")

    attempt_count = len(diag_hits) + len(genai_hits) + len(asim_hits)
    threshold = 3
    if attempt_count < threshold:
        return format_findings([])

    pivot = genai_hits[0] if genai_hits else (diag_hits[0] if diag_hits else {})
    finding = CorrelationFinding(
        rule_id="AITD-002",
        title="Content Safety Filter Violation Burst",
        severity="Medium",
        signals_fused=signals,
        entities={
            "user": pivot.get("UserId") or pivot.get("identity_claim_upn_s"),
            "ip": pivot.get("ClientIP") or pivot.get("CallerIPAddress"),
            "agent": pivot.get("AgentName"),
        },
        attempt_count=attempt_count,
        threshold=threshold,
        window="1h",
        mitre_atlas=[],
        owasp_llm=["LLM01", "LLM02"],
        nist_ai_rmf=["MEASURE 2.7"],
        ir_playbook="Data Leakage",
        recommended_action=(
            f"Review flagged categories ({', '.join(sorted(categories)) or 'n/a'}), "
            f"check for filter-bypass probing, enforce acceptable-use policy {_HUMAN_APPROVAL}"
        ),
        confidence=_confidence(signals, bool(caveats)),
        degraded=bool(caveats),
        data_caveats=caveats,
    )
    return format_findings([finding])


# ---------------------------------------------------------------------------
# Rule AITD-003 — Rate-limit / cost abuse
# ---------------------------------------------------------------------------


async def detect_rate_limit_cost_abuse(hours_back: int = 1) -> str:
    """Detect AI cost / rate-limit abuse by counting HTTP 429 responses per caller
    across Azure Diagnostics and API Management. Fires when a single caller
    exceeds 5 throttled requests in the window (cost-harvesting / DoS).
    """
    hours_back = _clamp_hours(hours_back)
    signals: list[str] = []
    per_caller: dict[str, int] = {}

    diag_rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        "| where httpStatusCode_d == 429\n"
        "| project TimeGenerated, CallerIPAddress, identity_claim_upn_s, Resource\n"
        "| limit 200",
        hours_back,
    )
    diag_429 = [r for r in diag_rows if int(r.get("httpStatusCode_d", 0) or 0) == 429]
    if diag_429:
        signals.append("AzureDiagnostics")
    for r in diag_429:
        per_caller[str(r.get("CallerIPAddress", "unknown"))] = (
            per_caller.get(str(r.get("CallerIPAddress", "unknown")), 0) + 1
        )

    apim_rows = await _query(
        "ApiManagementGatewayLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResponseCode == 429\n"
        "| project TimeGenerated, ApiId, CallerIpAddress, ResponseCode, Url\n"
        "| limit 200",
        hours_back,
    )
    apim_429 = [r for r in apim_rows if int(r.get("ResponseCode", 0) or 0) == 429]
    if apim_429:
        signals.append("ApiManagementGatewayLogs")
    for r in apim_429:
        per_caller[str(r.get("CallerIpAddress", "unknown"))] = (
            per_caller.get(str(r.get("CallerIpAddress", "unknown")), 0) + 1
        )

    threshold = 5
    abusers = {ip: n for ip, n in per_caller.items() if n >= threshold}
    if not abusers:
        return format_findings([])

    findings = []
    for ip, count in sorted(abusers.items(), key=lambda kv: kv[1], reverse=True):
        findings.append(
            CorrelationFinding(
                rule_id="AITD-003",
                title="Rate-Limit / Cost Abuse",
                severity="Medium",
                signals_fused=signals,
                entities={"ip": ip},
                attempt_count=count,
                threshold=threshold,
                window="10m",
                mitre_atlas=["AML.T0034"],
                owasp_llm=[],
                nist_ai_rmf=["MANAGE 2.1"],
                ir_playbook="Model Access Control",
                recommended_action=(
                    f"Throttle/block {ip} at the gateway, assess wallet-attack cost "
                    f"impact, validate the calling identity {_HUMAN_APPROVAL}"
                ),
                confidence=_confidence(signals, False),
            )
        )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-005 — Coordinated prompt attack
# ---------------------------------------------------------------------------


async def detect_coordinated_prompt_attack(hours_back: int = 1) -> str:
    """Detect coordinated prompt-injection campaigns: identical prompts (same
    SHA-256) submitted across many distinct services or agents. Fires at 3+
    distinct services OR 5+ distinct agents sharing one prompt hash.
    """
    hours_back = _clamp_hours(hours_back)

    genai_rows = await _query(
        "AppGenAIContent\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where isnotempty(PromptHash)\n"
        "| project TimeGenerated, PromptHash, ServiceName, AgentName, "
        "DeploymentName, UserId\n"
        "| limit 200",
        hours_back,
    )

    by_hash: dict[str, dict[str, set[str]]] = {}
    for r in genai_rows:
        h = str(r.get("PromptHash", ""))
        if not h:
            continue
        bucket = by_hash.setdefault(h, {"services": set(), "agents": set(), "users": set()})
        if r.get("ServiceName"):
            bucket["services"].add(str(r["ServiceName"]))
        if r.get("AgentName"):
            bucket["agents"].add(str(r["AgentName"]))
        if r.get("UserId"):
            bucket["users"].add(str(r["UserId"]))

    findings = []
    for h, bucket in by_hash.items():
        n_services, n_agents = len(bucket["services"]), len(bucket["agents"])
        if n_services >= 3 or n_agents >= 5:
            findings.append(
                CorrelationFinding(
                    rule_id="AITD-005",
                    title="Coordinated Prompt Attack",
                    severity="High",
                    signals_fused=["AppGenAIContent"],
                    entities={"prompt_sha256": h},
                    attempt_count=max(n_services, n_agents),
                    threshold=3,
                    window="1h",
                    mitre_atlas=["AML.T0051"],
                    owasp_llm=["LLM01"],
                    nist_ai_rmf=["MEASURE 2.6"],
                    ir_playbook="Prompt Injection",
                    recommended_action=(
                        f"Identify originating identities/IPs across {n_services} services / "
                        f"{n_agents} agents and block the coordinated source {_HUMAN_APPROVAL}"
                    ),
                    confidence="High",
                )
            )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-006 — Malicious AI model
# ---------------------------------------------------------------------------


async def detect_malicious_ai_model(hours_back: int = 1) -> str:
    """Detect deployment/invocation of malicious or unsanctioned AI models by
    fusing Defender model-integrity alerts, their AlertEvidence (file hashes),
    and projected agent risk events. Fires on any model-integrity alert.
    """
    hours_back = _clamp_hours(hours_back)
    signals: list[str] = []
    caveats: list[str] = []

    defender = _resolve_defender()
    model_alerts = await defender.list_ai_security_alerts(category="MaliciousModel")
    if not model_alerts:
        return format_findings([])
    signals.append("SecurityAlert")

    alert = model_alerts[0]
    evidence = await defender.get_alert_evidence(alert.get("SystemAlertId", ""))
    file_hash = next(
        (e.get("SHA256") for e in evidence if e.get("EntityType") == "File"), None
    )
    if evidence:
        signals.append("AlertEvidence")

    asim_rows, asim_ok = await _preview_rows(
        "AADAgentRiskEvents",
        "AADAgentRiskEvents\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where RiskLevel in ('medium','high')\n"
        "| project TimeGenerated, AgentDisplayName, RiskLevel, RiskEvidence\n"
        "| limit 200",
        hours_back,
    )
    if asim_rows:
        signals.append("AADAgentRiskEvents")
    elif not asim_ok:
        caveats.append("AADAgentRiskEvents unavailable (not GA) — agent-risk arm skipped")

    finding = CorrelationFinding(
        rule_id="AITD-006",
        title="Malicious AI Model",
        severity="High",
        signals_fused=signals,
        entities={
            "model": alert.get("CompromisedEntity"),
            "agent": asim_rows[0].get("AgentDisplayName") if asim_rows else None,
            "prompt_sha256": file_hash,
        },
        attempt_count=len(model_alerts),
        threshold=1,
        window="1h",
        mitre_atlas=["AML.T0020", "AML.T0010"],
        owasp_llm=["LLM05"],
        nist_ai_rmf=["MAP 1.1", "MANAGE 4.1"],
        ir_playbook="Model Access Control",
        recommended_action=(
            f"Quarantine the model artifact (SHA256 {file_hash or 'n/a'}), validate "
            f"registry integrity, isolate the deployment {_HUMAN_APPROVAL}"
        ),
        confidence=_confidence(signals, bool(caveats)),
        degraded=bool(caveats),
        data_caveats=caveats,
    )
    return format_findings([finding])


# ---------------------------------------------------------------------------
# Single-signal enhancers (added to the Triage agent)
# ---------------------------------------------------------------------------


async def query_genai_content(content_flag: str = "", hours_back: int = 24) -> str:
    """Fetch GenAI model interactions (prompts, content-safety flags) from the
    AppGenAIContent table. content_flag optionally filters by safety category.
    """
    hours_back = _clamp_hours(hours_back)
    flag_filter = ""
    if content_flag:
        flag = _sanitize_literal(content_flag, "generic")
        flag_filter = f"| where ContentSafetyFlag =~ '{flag}'\n"

    rows = await _query(
        "AppGenAIContent\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        f"{flag_filter}"
        "| project TimeGenerated, UserId, AgentName, DeploymentName, "
        "ContentSafetyFlag, ContentSafetySeverity, ClientIP\n"
        "| order by TimeGenerated desc\n"
        "| limit 100",
        hours_back,
    )
    return rows_to_markdown(rows)


async def query_azure_diagnostics(status_code: str = "", hours_back: int = 24) -> str:
    """Fetch Azure Cognitive Services / OpenAI resource logs (AzureDiagnostics).
    status_code optionally filters by HTTP status (e.g. '429', '400').
    """
    hours_back = _clamp_hours(hours_back)
    status_filter = ""
    if status_code:
        code = _sanitize_literal(status_code, "status")
        status_filter = f"| where httpStatusCode_d == {int(code)}\n"

    rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        f"{status_filter}"
        "| project TimeGenerated, httpStatusCode_d, statusReason, "
        "CallerIPAddress, identity_claim_upn_s, Resource\n"
        "| order by TimeGenerated desc\n"
        "| limit 100",
        hours_back,
    )
    return rows_to_markdown(rows)


async def query_apim_logs(status_code: str = "", hours_back: int = 24) -> str:
    """Fetch API Management gateway logs (ApiManagementGatewayLogs) for AI
    backends. status_code optionally filters by HTTP response code.
    """
    hours_back = _clamp_hours(hours_back)
    status_filter = ""
    if status_code:
        code = _sanitize_literal(status_code, "status")
        status_filter = f"| where ResponseCode == {int(code)}\n"

    rows = await _query(
        "ApiManagementGatewayLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        f"{status_filter}"
        "| project TimeGenerated, ApiId, OperationId, CallerIpAddress, "
        "ResponseCode, Url\n"
        "| order by TimeGenerated desc\n"
        "| limit 100",
        hours_back,
    )
    return rows_to_markdown(rows)
