# src/tools/correlation_tools.py
"""Cross-signal correlation tools — used by the CorrelationAgent.

These fuse identity (Entra ID sign-ins), AI runtime telemetry (App Insights /
Azure Diagnostics), Defender XDR alerts, and threat intelligence to surface
multi-domain threats that no single signal reveals. Correlation and thresholding
run in Python so behaviour is identical in LOCAL_MODE and against a real
workspace; projected/preview tables degrade gracefully.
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

_HUMAN_APPROVAL = "— REQUIRES HUMAN APPROVAL"


def init_correlation_tools(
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
        "correlation tools not initialised — call init_correlation_tools() first"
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
# Rule AITD-004 — Anomalous source IP for AI user
# ---------------------------------------------------------------------------


async def correlate_anomalous_source_ip(user_upn: str = "", hours_back: int = 24) -> str:
    """Detect AI-service access from IPs outside a user's sign-in baseline,
    enriched with Entra ID sign-in risk. Recent Azure Diagnostics caller IPs that
    are not in the user's successful-sign-in baseline are flagged as anomalous.
    """
    hours_back = _clamp_hours(hours_back)
    user_filter = ""
    if user_upn:
        upn = _sanitize_literal(user_upn, "upn")
        user_filter = f"| where identity_claim_upn_s =~ '{upn}'\n"

    diag_rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        f"{user_filter}"
        "| project TimeGenerated, CallerIPAddress, identity_claim_upn_s, Resource\n"
        "| limit 200",
        hours_back,
    )
    signin_rows = await _query(
        "SigninLogs\n"
        "| where TimeGenerated >= ago(7d)\n"
        "| project TimeGenerated, UserPrincipalName, IPAddress, ResultType, "
        "RiskLevelDuringSignIn, Location\n"
        "| limit 200",
        hours_back,
    )

    # Baseline = IPs from successful sign-ins per user.
    baseline: dict[str, set[str]] = {}
    risk_by_user_ip: dict[tuple[str, str], str] = {}
    for r in signin_rows:
        user = str(r.get("UserPrincipalName", ""))
        ip = str(r.get("IPAddress", ""))
        if str(r.get("ResultType", "")) == "0":
            baseline.setdefault(user, set()).add(ip)
        risk_by_user_ip[(user, ip)] = str(r.get("RiskLevelDuringSignIn", "none"))

    findings = []
    seen: set[tuple[str, str]] = set()
    for r in diag_rows:
        user = str(r.get("identity_claim_upn_s", ""))
        ip = str(r.get("CallerIPAddress", ""))
        if not user or not ip or (user, ip) in seen:
            continue
        if ip in baseline.get(user, set()):
            continue  # known-good IP for this user
        seen.add((user, ip))
        risk = risk_by_user_ip.get((user, ip), "none")
        signals = ["AzureDiagnostics"]
        if (user, ip) in risk_by_user_ip:
            signals.append("SigninLogs")
        findings.append(
            CorrelationFinding(
                rule_id="AITD-004",
                title="Anomalous Source IP for AI User",
                severity="High" if risk in ("medium", "high") else "Medium",
                signals_fused=signals,
                entities={"user": user, "ip": ip, "model": r.get("Resource")},
                attempt_count=1,
                threshold=1,
                window="7d baseline",
                mitre_atlas=["AML.T0024"],
                owasp_llm=[],
                nist_ai_rmf=["MEASURE 2.7"],
                ir_playbook="Model Access Control",
                recommended_action=(
                    f"Validate {ip} against {user}'s known locations, require step-up "
                    f"auth, correlate with sign-in risk ({risk}) {_HUMAN_APPROVAL}"
                ),
                confidence=_confidence(signals, False),
            )
        )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-007 — Compromised account (failed GenAI + failed sign-ins)
# ---------------------------------------------------------------------------


async def correlate_compromised_account(hours_back: int = 24) -> str:
    """Correlate AI-service failures with Entra ID sign-in failures for the same
    user. An attacker cycling stolen credentials generates both. Fires on users
    with AI failures AND 3+ failed sign-ins.
    """
    hours_back = _clamp_hours(hours_back)
    signals: list[str] = []
    caveats: list[str] = []

    diag_rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        "| where httpStatusCode_d >= 400\n"
        "| project TimeGenerated, httpStatusCode_d, identity_claim_upn_s, CallerIPAddress\n"
        "| limit 200",
        hours_back,
    )
    ai_failures: dict[str, int] = {}
    for r in diag_rows:
        if int(r.get("httpStatusCode_d", 0) or 0) >= 400:
            user = str(r.get("identity_claim_upn_s", ""))
            if user:
                ai_failures[user] = ai_failures.get(user, 0) + 1
    if ai_failures:
        signals.append("AzureDiagnostics")

    asim_rows, asim_ok = await _preview_rows(
        "ASimAgentEventLogs",
        "ASimAgentEventLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, EventType, ActorUsername, EventErrorDetails\n"
        "| limit 200",
        hours_back,
    )
    for r in asim_rows:
        if str(r.get("EventType", "")).lower() in ("failure", "error", "blocked", "denied"):
            user = str(r.get("ActorUsername", ""))
            if user:
                ai_failures[user] = ai_failures.get(user, 0) + 1
    if asim_rows:
        signals.append("ASimAgentEventLogs")
    elif not asim_ok:
        caveats.append("ASimAgentEventLogs unavailable (not GA) — agent-failure arm skipped")

    signin_rows = await _query(
        "SigninLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResultType != '0'\n"
        "| project TimeGenerated, UserPrincipalName, IPAddress, ResultType, "
        "RiskLevelDuringSignIn\n"
        "| limit 200",
        hours_back,
    )
    failed_signins: dict[str, int] = {}
    ips_by_user: dict[str, set[str]] = {}
    for r in signin_rows:
        if str(r.get("ResultType", "")) != "0":
            user = str(r.get("UserPrincipalName", ""))
            if user:
                failed_signins[user] = failed_signins.get(user, 0) + 1
                ips_by_user.setdefault(user, set()).add(str(r.get("IPAddress", "")))
    if signin_rows:
        signals.append("SigninLogs")

    findings = []
    for user, fail_count in ai_failures.items():
        signin_fails = failed_signins.get(user, 0)
        if fail_count >= 1 and signin_fails >= 3:
            findings.append(
                CorrelationFinding(
                    rule_id="AITD-007",
                    title="Compromised Account (AI failures + failed sign-ins)",
                    severity="High",
                    signals_fused=signals,
                    entities={
                        "user": user,
                        "ip": next(iter(ips_by_user.get(user, {""})), ""),
                    },
                    attempt_count=fail_count + signin_fails,
                    threshold=3,
                    window="1h",
                    mitre_atlas=[],
                    owasp_llm=["LLM06"],
                    nist_ai_rmf=["MANAGE 4.1"],
                    ir_playbook="Agent Hijacking",
                    recommended_action=(
                        f"Revoke {user}'s tokens, reset credentials, enforce MFA, and "
                        f"assess downstream AI access ({fail_count} AI failures, "
                        f"{signin_fails} failed sign-ins) {_HUMAN_APPROVAL}"
                    ),
                    confidence=_confidence(signals, bool(caveats)),
                    degraded=bool(caveats),
                    data_caveats=caveats,
                )
            )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-008 — App telemetry x Defender alert correlation
# ---------------------------------------------------------------------------


async def correlate_app_telemetry_defender(hours_back: int = 24) -> str:
    """Correlate application-level AI anomalies (GenAI content flags + App Insights
    security traces) with Defender security alerts for the same entity. Dual
    confirmation across app + platform dramatically reduces false positives.
    """
    hours_back = _clamp_hours(hours_back)

    genai_rows = await _query(
        "AppGenAIContent\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, UserId, AgentName, ContentSafetyFlag\n"
        "| limit 200",
        hours_back,
    )
    trace_rows = await _query(
        "AppTraces\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, Message, AppRoleName, UserId, SessionId\n"
        "| limit 200",
        hours_back,
    )

    # Entities surfaced by app telemetry (users + agents/services).
    app_entities: dict[str, int] = {}
    for r in genai_rows:
        for key in (r.get("UserId"), r.get("AgentName")):
            if key:
                app_entities[str(key)] = app_entities.get(str(key), 0) + 1
    for r in trace_rows:
        for key in (r.get("UserId"), r.get("AppRoleName")):
            if key:
                app_entities[str(key)] = app_entities.get(str(key), 0) + 1

    defender_alerts = await _resolve_defender().list_ai_security_alerts()
    alert_entities: dict[str, dict] = {}
    for a in defender_alerts:
        for key in (a.get("CompromisedEntity"), a.get("AccountUpn")):
            if key:
                alert_entities[str(key)] = a

    findings = []
    for entity, app_count in app_entities.items():
        if entity in alert_entities:
            alert = alert_entities[entity]
            findings.append(
                CorrelationFinding(
                    rule_id="AITD-008",
                    title="App Telemetry × Defender Alert Correlation",
                    severity=alert.get("AlertSeverity", "High"),
                    signals_fused=["AppGenAIContent", "AppTraces", "SecurityAlert"],
                    entities={"user": entity, "agent": alert.get("CompromisedEntity")},
                    attempt_count=app_count,
                    threshold=1,
                    window="1h",
                    mitre_atlas=[t.strip() for t in str(alert.get("Techniques", "")).split(",") if t.strip()],
                    owasp_llm=[],
                    nist_ai_rmf=["MEASURE 2.6", "MANAGE 4.1"],
                    ir_playbook="Multi",
                    recommended_action=(
                        f"Confirmed by Defender alert '{alert.get('AlertName')}' — assess "
                        f"blast radius and execute the containment playbook {_HUMAN_APPROVAL}"
                    ),
                    confidence="High",
                )
            )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-009 — Threat intelligence IP correlation
# ---------------------------------------------------------------------------


async def correlate_threat_intel_ip(hours_back: int = 24) -> str:
    """Match IPs accessing AI services against active threat-intel indicators.
    Fires when a known-malicious IP contacts any Azure AI endpoint, attaching the
    TI confidence and threat type.
    """
    hours_back = _clamp_hours(hours_back)

    ti_indicators = await _resolve_defender().list_threat_intel_indicators()
    ti_ips = {
        str(i.get("ObservableValue")): i
        for i in ti_indicators
        if i.get("ObservableType") == "ipv4-addr" and i.get("IsActive")
    }
    if not ti_ips:
        return format_findings([])

    diag_rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        "| project TimeGenerated, CallerIPAddress, identity_claim_upn_s, Resource\n"
        "| limit 200",
        hours_back,
    )
    trace_rows = await _query(
        "AppTraces\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, ClientIP, UserId, AppRoleName\n"
        "| limit 200",
        hours_back,
    )

    access: dict[str, dict[str, set[str]]] = {}
    for r in diag_rows:
        ip = str(r.get("CallerIPAddress", ""))
        if ip in ti_ips:
            bucket = access.setdefault(ip, {"users": set(), "sources": set()})
            if r.get("identity_claim_upn_s"):
                bucket["users"].add(str(r["identity_claim_upn_s"]))
            bucket["sources"].add("AzureDiagnostics")
    for r in trace_rows:
        ip = str(r.get("ClientIP", ""))
        if ip in ti_ips:
            bucket = access.setdefault(ip, {"users": set(), "sources": set()})
            if r.get("UserId"):
                bucket["users"].add(str(r["UserId"]))
            bucket["sources"].add("AppTraces")

    findings = []
    for ip, bucket in access.items():
        indicator = ti_ips[ip]
        findings.append(
            CorrelationFinding(
                rule_id="AITD-009",
                title="Threat Intelligence IP Correlation",
                severity="High",
                signals_fused=["ThreatIntelIndicators", *sorted(bucket["sources"])],
                entities={
                    "ip": ip,
                    "user": next(iter(bucket["users"]), "") or None,
                },
                attempt_count=len(bucket["users"]) or 1,
                threshold=1,
                window="14d",
                mitre_atlas=["AML.T0024"],
                owasp_llm=[],
                nist_ai_rmf=["MEASURE 2.7", "MANAGE 2.1"],
                ir_playbook="Model Access Control",
                recommended_action=(
                    f"Block {ip} (TI confidence {indicator.get('ConfidenceScore')}, "
                    f"{indicator.get('ThreatType')}), investigate impacted AI sessions "
                    f"{_HUMAN_APPROVAL}"
                ),
                confidence="High",
            )
        )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Single-signal reader (added to the ThreatIntel agent)
# ---------------------------------------------------------------------------


async def query_threat_intel_indicators_table(
    indicator_type: str = "ipv4-addr",
    days_back: int = 14,
) -> str:
    """Read active threat-intel indicators from the ThreatIntelIndicators table.
    indicator_type filters by observable type (e.g. 'ipv4-addr', 'file-sha256').
    """
    days_back = max(1, min(days_back, 30))
    type_filter = ""
    if indicator_type:
        itype = _sanitize_literal(indicator_type, "generic")
        type_filter = f"| where ObservableType =~ '{itype}'\n"

    rows = await _query(
        "ThreatIntelIndicators\n"
        f"| where TimeGenerated >= ago({days_back}d)\n"
        "| where IsActive == true\n"
        f"{type_filter}"
        "| project TimeGenerated, ObservableType, ObservableValue, "
        "ConfidenceScore, ThreatType, SourceSystem\n"
        "| limit 100",
        24,
    )
    return rows_to_markdown(rows)
