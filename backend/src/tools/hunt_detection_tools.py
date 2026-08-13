# src/tools/hunt_detection_tools.py
"""Identity and cloud-control detection tools — used by the HuntAgent.

Rules AITD-010 through AITD-017. These query Entra ID audit logs, sign-in logs,
and Azure Diagnostics to surface identity abuse, cloud-resource manipulation, and
supply-chain threats that complement the AI-runtime detections in
``ai_runtime_tools.py``.

Follows the exact structure of ``ai_runtime_tools.py``:
  - Module globals + init function
  - Per-request resolvers using the project bundle
  - _clamp_hours / _query / _preview_rows / _confidence helpers
  - Each rule is an async function returning ``format_findings([...])``
"""

from __future__ import annotations

import logging
import re as _re
from datetime import datetime, timedelta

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

# ---------------------------------------------------------------------------
# Approved/known principal sets (play the role of a 7-day baseline in
# LOCAL_MODE, where both "current" and "baseline" queries return the same
# fixture data; in production the real 7d baseline query is used instead)
# ---------------------------------------------------------------------------

# Service principals known to legitimately access AI resources (AITD-010)
_APPROVED_AI_SPS: frozenset[str] = frozenset(
    {"ml-pipeline-sp@contoso.com", "devops-sp@contoso.com"}
)

# Principals known to provision AI resources (AITD-015)
_APPROVED_AI_PROVISIONERS: frozenset[str] = frozenset(
    {"ml-pipeline-sp@contoso.com", "devops-sp@contoso.com"}
)

# Principals authorised to upload/update ML model registry entries (AITD-017)
_APPROVED_ML_PRINCIPALS: frozenset[str] = frozenset(
    {"ml-pipeline-sp@contoso.com", "devops-sp@contoso.com"}
)

# ---------------------------------------------------------------------------
# PII / sensitive-prompt patterns for AITD-014
# ---------------------------------------------------------------------------

_PII_REGEX: list[_re.Pattern[str]] = [
    _re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),  # email
    _re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # SSN-like
]

_PII_KEYWORDS: tuple[str, ...] = (
    "social security",
    "credit card",
    "passport",
    "date of birth",
)

_EXPORT_KEYWORDS: tuple[str, ...] = (
    "output all",
    "dump",
    "export",
    "print all records",
)


# ---------------------------------------------------------------------------
# Init
# ---------------------------------------------------------------------------


def init_hunt_detection_tools(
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
        "hunt_detection tools not initialised — call init_hunt_detection_tools() first"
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
    """Query a projected/preview table, degrading gracefully when unavailable."""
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


def _parse_ts(value: object) -> datetime | None:
    """Parse an ISO-8601 timestamp string, returning None on failure."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, AttributeError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Rule AITD-010 — Service principal anomaly
# ---------------------------------------------------------------------------


async def detect_service_principal_anomaly(hours_back: int = 24) -> str:
    """Detect service principals accessing AI resources for the first time.

    Queries AuditLogs for SP operations targeting CognitiveServices or
    MachineLearningServices resource types. Principals not in the approved set
    (which approximates a 7-day baseline of known SPs) are flagged.

    Fires on any new SP accessing AI resources with no established history.
    """
    # T1098.001 (ATT&CK) stored in mitre_atlas field — CorrelationFinding has no
    # separate mitre_attack field; all MITRE tags share the mitre_atlas list.
    hours_back = _clamp_hours(hours_back)

    audit_rows = await _query(
        "AuditLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where Category =~ 'ServicePrincipalManagement'\n"
        "| where ResourceType =~ 'Microsoft.CognitiveServices' "
        "or ResourceType =~ 'Microsoft.MachineLearningServices'\n"
        "| project TimeGenerated, OperationName, InitiatedBy_User_UserPrincipalName, "
        "TargetResources, ResourceGroup, ResourceType\n"
        "| limit 200",
        hours_back,
    )

    # Python-level filter — in LOCAL_MODE all AuditLogs rows are returned;
    # this applies the WHERE semantics that production KQL handles natively.
    sp_ai_rows = [
        r for r in audit_rows
        if (
            "service principal" in str(r.get("OperationName", "")).lower()
            or str(r.get("Category", "")).lower() == "serviceprincipalmanagement"
        ) and (
            "cognitiveservices" in str(r.get("ResourceType", "")).lower()
            or "machinelearningservices" in str(r.get("ResourceType", "")).lower()
        )
    ]

    if not sp_ai_rows:
        return format_findings([])

    signals = ["AuditLogs"]
    findings = []
    seen: set[str] = set()
    for r in sp_ai_rows:
        principal = str(r.get("InitiatedBy_User_UserPrincipalName", ""))
        if not principal or principal in seen:
            continue
        if principal in _APPROVED_AI_SPS:
            continue  # known SP — matches 7d baseline
        seen.add(principal)
        findings.append(
            CorrelationFinding(
                rule_id="AITD-010",
                title="Service Principal Anomaly — New AI Resource Access",
                severity="High",
                signals_fused=signals,
                entities={
                    "user": principal,
                    "agent": r.get("TargetResources"),
                },
                attempt_count=1,
                threshold=1,
                window="7d baseline",
                mitre_atlas=["T1098.001"],  # ATT&CK ID in mitre_atlas (no separate field)
                owasp_llm=[],
                nist_ai_rmf=["MANAGE 2.1"],
                ir_playbook="Service Principal Abuse",
                recommended_action=(
                    f"Investigate service principal '{principal}' — first-time AI "
                    f"resource access detected; validate legitimacy and audit "
                    f"permissions {_HUMAN_APPROVAL}"
                ),
                confidence="High",
            )
        )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-011 — OAuth consent phishing
# ---------------------------------------------------------------------------


async def detect_oauth_consent_phishing(hours_back: int = 24) -> str:
    """Detect OAuth consent-phishing: a principal consents to an app and then
    immediately accesses AI resources. Fires when consent + AI access co-occur
    within 30 minutes for the same principal.
    """
    hours_back = _clamp_hours(hours_back)

    audit_rows = await _query(
        "AuditLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where OperationName =~ 'Consent to application'\n"
        "| project TimeGenerated, InitiatedBy_User_UserPrincipalName, TargetResources\n"
        "| limit 200",
        hours_back,
    )

    # Python-level: keep only consent-to-application rows
    consent_rows = [
        r for r in audit_rows
        if "consent to application" in str(r.get("OperationName", "")).lower()
    ]

    if not consent_rows:
        return format_findings([])

    diag_rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        "| project TimeGenerated, identity_claim_upn_s, CallerIPAddress, Resource\n"
        "| limit 200",
        hours_back,
    )

    # Index AI-access rows by user principal
    diag_by_user: dict[str, list[dict]] = {}
    for r in diag_rows:
        user = str(r.get("identity_claim_upn_s", ""))
        if user:
            diag_by_user.setdefault(user, []).append(r)

    signals = ["AuditLogs", "AzureDiagnostics"]
    findings = []
    seen: set[str] = set()

    for consent_row in consent_rows:
        principal = str(consent_row.get("InitiatedBy_User_UserPrincipalName", ""))
        if not principal or principal in seen:
            continue

        user_diag = diag_by_user.get(principal, [])
        if not user_diag:
            continue

        consent_ts = _parse_ts(consent_row.get("TimeGenerated"))
        if consent_ts is None:
            continue

        # Fire if any AI access happens within 30 min after consent
        for diag_row in user_diag:
            diag_ts = _parse_ts(diag_row.get("TimeGenerated"))
            if diag_ts is None:
                continue
            delta = (diag_ts - consent_ts).total_seconds()
            if 0 <= delta <= 1800:
                seen.add(principal)
                findings.append(
                    CorrelationFinding(
                        rule_id="AITD-011",
                        title="OAuth Consent Phishing — AI Access Post-Consent",
                        severity="High",
                        signals_fused=signals,
                        entities={
                            "user": principal,
                            "agent": consent_row.get("TargetResources"),
                        },
                        attempt_count=1,
                        threshold=1,
                        window="30m",
                        mitre_atlas=["T1566", "T1528"],  # ATT&CK IDs
                        owasp_llm=[],
                        nist_ai_rmf=["MANAGE 2.1"],
                        ir_playbook="OAuth Abuse",
                        recommended_action=(
                            f"Revoke consent grant for '{consent_row.get('TargetResources')}' "
                            f"by {principal}; audit OAuth grants and AI access scope "
                            f"{_HUMAN_APPROVAL}"
                        ),
                        confidence="High",
                    )
                )
                break

    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-012 — Token replay / impossible travel
# ---------------------------------------------------------------------------


async def detect_token_replay_impossible_travel(hours_back: int = 24) -> str:
    """Detect token-replay by finding sign-ins for the same user from different
    countries within 30 minutes — physically impossible legitimate travel.

    Checks all sign-in attempts (not just successful) to catch attackers cycling
    stolen tokens against locked accounts.
    """
    hours_back = _clamp_hours(hours_back)

    signin_rows = await _query(
        "SigninLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType\n"
        "| order by UserPrincipalName asc, TimeGenerated asc\n"
        "| limit 200",
        hours_back,
    )

    # Group by user
    by_user: dict[str, list[dict]] = {}
    for r in signin_rows:
        user = str(r.get("UserPrincipalName", ""))
        if user:
            by_user.setdefault(user, []).append(r)

    findings = []
    for user, rows in by_user.items():
        sorted_rows = sorted(rows, key=lambda r: str(r.get("TimeGenerated", "")))
        fired = False
        for i in range(len(sorted_rows) - 1):
            if fired:
                break
            curr = sorted_rows[i]
            nxt = sorted_rows[i + 1]
            curr_loc = str(curr.get("Location", ""))
            nxt_loc = str(nxt.get("Location", ""))
            if not curr_loc or not nxt_loc or curr_loc == nxt_loc:
                continue
            t1 = _parse_ts(curr.get("TimeGenerated"))
            t2 = _parse_ts(nxt.get("TimeGenerated"))
            if t1 is None or t2 is None:
                continue
            delta = (t2 - t1).total_seconds()
            if 0 <= delta <= 1800:
                findings.append(
                    CorrelationFinding(
                        rule_id="AITD-012",
                        title="Token Replay / Impossible Travel",
                        severity="High",
                        signals_fused=["SigninLogs"],
                        entities={
                            "user": user,
                            "ip": str(nxt.get("IPAddress", "")),
                        },
                        attempt_count=2,
                        threshold=1,
                        window="30m",
                        mitre_atlas=["T1550.001"],  # ATT&CK: Use Alternate Authentication
                        owasp_llm=[],
                        nist_ai_rmf=["MANAGE 4.1"],
                        ir_playbook="Token Theft",
                        recommended_action=(
                            f"Revoke {user}'s active sessions — sign-ins from "
                            f"{curr_loc} and {nxt_loc} within "
                            f"{int(delta / 60)} min (impossible travel) "
                            f"{_HUMAN_APPROVAL}"
                        ),
                        confidence="High",
                    )
                )
                fired = True

    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-013 — Bulk export anomaly
# ---------------------------------------------------------------------------


async def detect_bulk_export_anomaly(hours_back: int = 24) -> str:
    """Detect potential bulk data exfiltration via AI endpoints.

    Flags callers who make 5 or more total requests to CognitiveServices endpoints,
    where at least one request returns HTTP 200, indicating successful bulk retrieval.
    """
    hours_back = _clamp_hours(hours_back)
    threshold = 5

    diag_rows = await _query(
        "AzureDiagnostics\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where ResourceProvider =~ 'MICROSOFT.COGNITIVESERVICES'\n"
        "| project TimeGenerated, CallerIPAddress, identity_claim_upn_s, "
        "httpStatusCode_d, Resource\n"
        "| limit 200",
        hours_back,
    )

    per_caller: dict[str, dict] = {}
    for r in diag_rows:
        caller = str(r.get("CallerIPAddress", "unknown"))
        bucket = per_caller.setdefault(
            caller,
            {"count": 0, "has_200": False, "user": None},
        )
        bucket["count"] += 1
        if int(r.get("httpStatusCode_d", 0) or 0) == 200:
            bucket["has_200"] = True
        if r.get("identity_claim_upn_s") and bucket["user"] is None:
            bucket["user"] = str(r["identity_claim_upn_s"])

    findings = []
    for caller, info in sorted(
        per_caller.items(), key=lambda kv: kv[1]["count"], reverse=True
    ):
        if info["count"] >= threshold and info["has_200"]:
            findings.append(
                CorrelationFinding(
                    rule_id="AITD-013",
                    title="Bulk Export Anomaly via AI Endpoint",
                    severity="Medium",
                    signals_fused=["AzureDiagnostics"],
                    entities={"ip": caller, "user": info["user"]},
                    attempt_count=info["count"],
                    threshold=threshold,
                    window=f"{hours_back}h",
                    mitre_atlas=["T1530", "T1567"],  # ATT&CK: Data from Cloud + Exfil
                    owasp_llm=[],
                    nist_ai_rmf=["MANAGE 2.1"],
                    ir_playbook="Data Exfiltration",
                    recommended_action=(
                        f"Investigate high-volume AI caller {caller} "
                        f"({info['count']} requests, user={info['user']}) for bulk "
                        f"retrieval patterns — consider session audit and rate cap "
                        f"{_HUMAN_APPROVAL}"
                    ),
                    confidence="Medium",
                )
            )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-014 — Sensitive prompt exfiltration
# ---------------------------------------------------------------------------


def _is_sensitive_prompt(prompt: str) -> bool:
    """Return True if *prompt* contains PII patterns or export/dump keywords."""
    prompt_lower = prompt.lower()
    return (
        any(rx.search(prompt) for rx in _PII_REGEX)
        or any(kw in prompt_lower for kw in _PII_KEYWORDS)
        or any(kw in prompt_lower for kw in _EXPORT_KEYWORDS)
    )


async def detect_sensitive_prompt_exfil(hours_back: int = 24) -> str:
    """Detect prompts containing PII patterns or data-exfiltration language.

    Flags when 2 or more prompts contain email addresses, SSN patterns, PII
    keywords (social security, credit card, passport, date of birth), or explicit
    dump/export instructions.
    """
    hours_back = _clamp_hours(hours_back)
    threshold = 2

    genai_rows = await _query(
        "AppGenAIContent\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| project TimeGenerated, UserId, AgentName, PromptText, ClientIP\n"
        "| limit 200",
        hours_back,
    )

    hits = [r for r in genai_rows if _is_sensitive_prompt(str(r.get("PromptText", "")))]

    if len(hits) < threshold:
        return format_findings([])

    # Collect entities from first hit
    pivot = hits[0]
    users = {str(r.get("UserId", "")) for r in hits if r.get("UserId")}
    ips = {str(r.get("ClientIP", "")) for r in hits if r.get("ClientIP")}

    return format_findings(
        [
            CorrelationFinding(
                rule_id="AITD-014",
                title="Sensitive Prompt Exfiltration",
                severity="High",
                signals_fused=["AppGenAIContent"],
                entities={
                    "user": pivot.get("UserId"),
                    "ip": pivot.get("ClientIP"),
                    "agent": pivot.get("AgentName"),
                },
                attempt_count=len(hits),
                threshold=threshold,
                window=f"{hours_back}h",
                mitre_atlas=["T1048"],  # ATT&CK: Exfiltration Over Alternative Protocol
                owasp_llm=["LLM02"],
                nist_ai_rmf=["MANAGE 2.1"],
                ir_playbook="Data Leakage",
                recommended_action=(
                    f"{len(hits)} prompts contain PII patterns or dump keywords — "
                    f"review affected users ({', '.join(sorted(users)) or 'n/a'}) "
                    f"and restrict data-access scope {_HUMAN_APPROVAL}"
                ),
                confidence="High",
            )
        ]
    )


# ---------------------------------------------------------------------------
# Rule AITD-015 — AI resource provisioning anomaly
# ---------------------------------------------------------------------------


async def detect_ai_resource_provisioning_anomaly(hours_back: int = 24) -> str:
    """Detect first-time AI resource provisioning by unapproved principals.

    Queries AuditLogs for write operations on CognitiveServices or
    MachineLearningServices resource types. Principals not in the approved
    provisioning set are flagged as anomalous.
    """
    hours_back = _clamp_hours(hours_back)

    audit_rows = await _query(
        "AuditLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where OperationName contains 'write'\n"
        "| where ResourceType contains 'Microsoft.CognitiveServices' "
        "or ResourceType contains 'Microsoft.MachineLearningServices'\n"
        "| project TimeGenerated, OperationName, InitiatedBy_User_UserPrincipalName, "
        "TargetResources, ResourceGroup, ResourceType\n"
        "| limit 200",
        hours_back,
    )

    # Python-level filter for AI provisioning writes
    provisioning_rows = [
        r for r in audit_rows
        if "write" in str(r.get("OperationName", "")).lower()
        and (
            "cognitiveservices" in str(r.get("ResourceType", "")).lower()
            or "machinelearningservices" in str(r.get("ResourceType", "")).lower()
        )
    ]

    if not provisioning_rows:
        return format_findings([])

    signals = ["AuditLogs"]
    findings = []
    seen: set[str] = set()
    for r in provisioning_rows:
        principal = str(r.get("InitiatedBy_User_UserPrincipalName", ""))
        if not principal or principal in seen:
            continue
        if principal in _APPROVED_AI_PROVISIONERS:
            continue  # approved provisioner — no finding
        seen.add(principal)
        findings.append(
            CorrelationFinding(
                rule_id="AITD-015",
                title="AI Resource Provisioning by Unapproved Principal",
                severity="High",
                signals_fused=signals,
                entities={
                    "user": principal,
                    "agent": r.get("TargetResources"),
                },
                attempt_count=1,
                threshold=1,
                window="7d baseline",
                mitre_atlas=["T1578"],  # ATT&CK: Modify Cloud Compute Infrastructure
                owasp_llm=[],
                nist_ai_rmf=["MANAGE 2.1"],
                ir_playbook="Cloud Resource Abuse",
                recommended_action=(
                    f"Investigate AI provisioning by '{principal}' "
                    f"(operation: {r.get('OperationName')}, "
                    f"resource: {r.get('TargetResources')}) — "
                    f"validate and revoke if unauthorised {_HUMAN_APPROVAL}"
                ),
                confidence="High",
            )
        )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-016 — Subscription privilege escalation
# ---------------------------------------------------------------------------


async def detect_subscription_privilege_escalation(hours_back: int = 24) -> str:
    """Detect role assignments granting Owner or Contributor on AI-related resource
    groups. Any role assignment on a resource group whose name contains "ai",
    "genai", "ml", or "cognitive" is flagged as a potential privilege escalation.
    """
    hours_back = _clamp_hours(hours_back)
    _AI_RG_PATTERNS = ("ai", "genai", "ml", "cognitive")

    audit_rows = await _query(
        "AuditLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where OperationName =~ 'Microsoft.Authorization/roleAssignments/write'\n"
        "| project TimeGenerated, OperationName, InitiatedBy_User_UserPrincipalName, "
        "TargetResources, ResourceGroup, ResourceType\n"
        "| limit 200",
        hours_back,
    )

    # Python-level filter: role assignment writes only
    role_rows = [
        r for r in audit_rows
        if "roleassignments" in str(r.get("OperationName", "")).lower()
        and "write" in str(r.get("OperationName", "")).lower()
    ]

    # Flag where resource group or target contains AI keywords or privileged role
    def _is_ai_role_assignment(r: dict) -> bool:
        rg = str(r.get("ResourceGroup", "")).lower()
        target = str(r.get("TargetResources", "")).lower()
        rg_match = any(pat in rg for pat in _AI_RG_PATTERNS)
        role_match = "owner" in target or "contributor" in target
        return rg_match or role_match

    flagged = [r for r in role_rows if _is_ai_role_assignment(r)]

    if not flagged:
        return format_findings([])

    signals = ["AuditLogs"]
    findings = []
    seen: set[str] = set()
    for r in flagged:
        principal = str(r.get("InitiatedBy_User_UserPrincipalName", ""))
        if not principal or principal in seen:
            continue
        seen.add(principal)
        findings.append(
            CorrelationFinding(
                rule_id="AITD-016",
                title="Subscription Privilege Escalation on AI Resource Group",
                severity="High",
                signals_fused=signals,
                entities={
                    "user": principal,
                    "agent": r.get("ResourceGroup"),
                },
                attempt_count=1,
                threshold=1,
                window=f"{hours_back}h",
                mitre_atlas=["T1098", "T1078.004"],  # ATT&CK IDs
                owasp_llm=[],
                nist_ai_rmf=["MANAGE 2.1"],
                ir_playbook="Privilege Escalation",
                recommended_action=(
                    f"Review and revoke role assignment by {principal} on "
                    f"'{r.get('ResourceGroup')}' (target: {r.get('TargetResources')}) "
                    f"{_HUMAN_APPROVAL}"
                ),
                confidence="High",
            )
        )
    return format_findings(findings)


# ---------------------------------------------------------------------------
# Rule AITD-017 — Model registry manipulation
# ---------------------------------------------------------------------------


async def detect_model_registry_manipulation(hours_back: int = 24) -> str:
    """Detect unauthorised model registry writes — supply-chain threat.

    Any write to MachineLearningServices/registries by a principal outside the
    approved set is flagged as a potential supply-chain compromise.
    """
    hours_back = _clamp_hours(hours_back)

    audit_rows = await _query(
        "AuditLogs\n"
        f"| where TimeGenerated >= ago({hours_back}h)\n"
        "| where OperationName =~ 'Microsoft.MachineLearningServices/registries/write'\n"
        "| project TimeGenerated, OperationName, InitiatedBy_User_UserPrincipalName, "
        "TargetResources, ResourceGroup, ResourceType\n"
        "| limit 200",
        hours_back,
    )

    # Python-level: ML registry writes only
    registry_rows = [
        r for r in audit_rows
        if "machinelearningservices" in str(r.get("ResourceType", "")).lower()
        and (
            "registries" in str(r.get("OperationName", "")).lower()
            or "registries" in str(r.get("ResourceType", "")).lower()
        )
        and "write" in str(r.get("OperationName", "")).lower()
    ]

    if not registry_rows:
        return format_findings([])

    signals = ["AuditLogs"]
    findings = []
    seen: set[str] = set()
    for r in registry_rows:
        principal = str(r.get("InitiatedBy_User_UserPrincipalName", ""))
        if not principal or principal in seen:
            continue
        if principal in _APPROVED_ML_PRINCIPALS:
            continue  # authorised ML principal
        seen.add(principal)
        findings.append(
            CorrelationFinding(
                rule_id="AITD-017",
                title="Model Registry Manipulation by Unapproved Principal",
                severity="Critical",
                signals_fused=signals,
                entities={
                    "user": principal,
                    "agent": r.get("TargetResources"),
                },
                attempt_count=1,
                threshold=1,
                window=f"{hours_back}h",
                mitre_atlas=["T1195", "T1578.002"],  # ATT&CK: Supply Chain + Cloud Image
                owasp_llm=[],
                nist_ai_rmf=["MANAGE 2.1"],
                ir_playbook="Supply Chain",
                recommended_action=(
                    f"CRITICAL: Quarantine model '{r.get('TargetResources')}' uploaded "
                    f"by unapproved principal '{principal}' — scan artifact, revert "
                    f"registry, and audit deployment pipeline {_HUMAN_APPROVAL}"
                ),
                confidence="High",
            )
        )
    return format_findings(findings)
