# src/tools/catalog_tools.py
"""Detection pattern catalog — pure data lookup, no client injection required.

Lists all 17 AITD rules with their tier, agent, signals, MITRE tags, OWASP LLM
mappings, severity, and IR playbook. Exposes two async query functions used by
the HuntAgent for coverage discovery and technique-based lookups.
"""

from __future__ import annotations

from .formatting import rows_to_markdown

# ---------------------------------------------------------------------------
# Detection pattern catalog (all 17 AITD rules)
#
# Tier 1 = single-signal query helpers (query_genai_content etc.)
# Tier 2 = deterministic multi-signal correlation rules (AITD-001..009)
# Tier 3 = identity/cloud detection rules driven by HuntAgent (AITD-010..017)
# ---------------------------------------------------------------------------

_CATALOG: list[dict] = [
    # ---- Tier 2: AI Runtime (AIRuntimeAgent) --------------------------------
    {
        "rule_id": "AITD-001",
        "title": "Prompt Injection / Jailbreak",
        "tier": 2,
        "agent": "AIRuntimeAgent",
        "signals": ["AppGenAIContent", "ASimAgentEventLogs", "SecurityAlert"],
        "mitre_tags": ["AML.T0051", "AML.T0054"],
        "owasp_llm": ["LLM01"],
        "severity": "High",
        "ir_playbook": "Prompt Injection",
    },
    {
        "rule_id": "AITD-002",
        "title": "Content Safety Filter Violation Burst",
        "tier": 2,
        "agent": "AIRuntimeAgent",
        "signals": ["AzureDiagnostics", "AppGenAIContent", "ASimAgentEventLogs"],
        "mitre_tags": [],
        "owasp_llm": ["LLM01", "LLM02"],
        "severity": "Medium",
        "ir_playbook": "Data Leakage",
    },
    {
        "rule_id": "AITD-003",
        "title": "Rate-Limit / Cost Abuse",
        "tier": 2,
        "agent": "AIRuntimeAgent",
        "signals": ["AzureDiagnostics", "ApiManagementGatewayLogs"],
        "mitre_tags": ["AML.T0034"],
        "owasp_llm": [],
        "severity": "Medium",
        "ir_playbook": "Model Access Control",
    },
    # ---- Tier 2: Correlation (CorrelationAgent) -----------------------------
    {
        "rule_id": "AITD-004",
        "title": "Anomalous Source IP for AI User",
        "tier": 2,
        "agent": "CorrelationAgent",
        "signals": ["AzureDiagnostics", "SigninLogs"],
        "mitre_tags": ["AML.T0024"],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "Model Access Control",
    },
    {
        "rule_id": "AITD-005",
        "title": "Coordinated Prompt Attack",
        "tier": 2,
        "agent": "AIRuntimeAgent",
        "signals": ["AppGenAIContent"],
        "mitre_tags": ["AML.T0051"],
        "owasp_llm": ["LLM01"],
        "severity": "High",
        "ir_playbook": "Prompt Injection",
    },
    {
        "rule_id": "AITD-006",
        "title": "Malicious AI Model",
        "tier": 2,
        "agent": "AIRuntimeAgent",
        "signals": ["SecurityAlert", "AlertEvidence", "AADAgentRiskEvents"],
        "mitre_tags": ["AML.T0020", "AML.T0010"],
        "owasp_llm": ["LLM05"],
        "severity": "High",
        "ir_playbook": "Model Access Control",
    },
    {
        "rule_id": "AITD-007",
        "title": "Compromised Account (AI failures + failed sign-ins)",
        "tier": 2,
        "agent": "CorrelationAgent",
        "signals": ["AzureDiagnostics", "ASimAgentEventLogs", "SigninLogs"],
        "mitre_tags": [],
        "owasp_llm": ["LLM06"],
        "severity": "High",
        "ir_playbook": "Agent Hijacking",
    },
    {
        "rule_id": "AITD-008",
        "title": "App Telemetry × Defender Alert Correlation",
        "tier": 2,
        "agent": "CorrelationAgent",
        "signals": ["AppGenAIContent", "AppTraces", "SecurityAlert"],
        "mitre_tags": [],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "Multi",
    },
    {
        "rule_id": "AITD-009",
        "title": "Threat Intelligence IP Correlation",
        "tier": 2,
        "agent": "CorrelationAgent",
        "signals": ["ThreatIntelIndicators", "AzureDiagnostics", "AppTraces"],
        "mitre_tags": ["AML.T0024"],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "Model Access Control",
    },
    # ---- Tier 3: Identity / Cloud (HuntAgent) --------------------------------
    {
        "rule_id": "AITD-010",
        "title": "Service Principal Anomaly — New AI Resource Access",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["AuditLogs"],
        "mitre_tags": ["T1098.001"],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "Service Principal Abuse",
    },
    {
        "rule_id": "AITD-011",
        "title": "OAuth Consent Phishing — AI Access Post-Consent",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["AuditLogs", "AzureDiagnostics"],
        "mitre_tags": ["T1566", "T1528"],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "OAuth Abuse",
    },
    {
        "rule_id": "AITD-012",
        "title": "Token Replay / Impossible Travel",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["SigninLogs"],
        "mitre_tags": ["T1550.001"],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "Token Theft",
    },
    {
        "rule_id": "AITD-013",
        "title": "Bulk Export Anomaly via AI Endpoint",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["AzureDiagnostics"],
        "mitre_tags": ["T1530", "T1567"],
        "owasp_llm": [],
        "severity": "Medium",
        "ir_playbook": "Data Exfiltration",
    },
    {
        "rule_id": "AITD-014",
        "title": "Sensitive Prompt Exfiltration",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["AppGenAIContent"],
        "mitre_tags": ["T1048"],
        "owasp_llm": ["LLM02"],
        "severity": "High",
        "ir_playbook": "Data Leakage",
    },
    {
        "rule_id": "AITD-015",
        "title": "AI Resource Provisioning by Unapproved Principal",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["AuditLogs"],
        "mitre_tags": ["T1578"],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "Cloud Resource Abuse",
    },
    {
        "rule_id": "AITD-016",
        "title": "Subscription Privilege Escalation on AI Resource Group",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["AuditLogs"],
        "mitre_tags": ["T1098", "T1078.004"],
        "owasp_llm": [],
        "severity": "High",
        "ir_playbook": "Privilege Escalation",
    },
    {
        "rule_id": "AITD-017",
        "title": "Model Registry Manipulation by Unapproved Principal",
        "tier": 3,
        "agent": "HuntAgent",
        "signals": ["AuditLogs"],
        "mitre_tags": ["T1195", "T1578.002"],
        "owasp_llm": [],
        "severity": "Critical",
        "ir_playbook": "Supply Chain",
    },
]


# ---------------------------------------------------------------------------
# Public tools
# ---------------------------------------------------------------------------


async def list_detection_patterns() -> str:
    """Return the full detection pattern catalog as a Markdown table.

    Includes all 17 AITD rules with their agent, tier, signals, MITRE tags,
    OWASP LLM mappings, severity, and IR playbook.
    """
    rows = [
        {
            "Rule ID": entry["rule_id"],
            "Title": entry["title"],
            "Tier": str(entry["tier"]),
            "Agent": entry["agent"],
            "Signals": ", ".join(entry["signals"]),
            "MITRE Tags": ", ".join(entry["mitre_tags"]) or "—",
            "OWASP LLM": ", ".join(entry["owasp_llm"]) or "—",
            "Severity": entry["severity"],
            "IR Playbook": entry["ir_playbook"],
        }
        for entry in _CATALOG
    ]
    return rows_to_markdown(rows)


async def get_coverage_by_technique(technique_id: str) -> str:
    """Return all detection rules that cover a given MITRE ATLAS or ATT&CK technique.

    technique_id: e.g. "AML.T0051", "T1098", "LLM01"

    Returns a Markdown list of matching rules, or a "no coverage" message when
    the technique is not mapped to any rule.
    """
    technique_upper = technique_id.strip().upper()
    matches = [
        entry
        for entry in _CATALOG
        if technique_upper in [t.upper() for t in entry["mitre_tags"]]
        or technique_upper in [o.upper() for o in entry["owasp_llm"]]
    ]

    if not matches:
        return (
            f"No detection rules currently cover technique `{technique_id}`. "
            "Consider adding a new AITD rule or enriching an existing one."
        )

    lines = [f"## Coverage for `{technique_id}`\n"]
    for entry in matches:
        lines.append(
            f"- **{entry['rule_id']}** — {entry['title']} "
            f"(Agent: {entry['agent']}, Severity: {entry['severity']}, "
            f"IR Playbook: {entry['ir_playbook']})"
        )
    return "\n".join(lines)
