# src/tools/formatting.py
"""Shared output schema, markdown formatting, and input sanitisation for the
correlation and AI-runtime detection tools.

The two detection tool modules (``ai_runtime_tools`` and ``correlation_tools``)
turn raw Log Analytics / Defender rows into a consistent ``CorrelationFinding``
and render them with :func:`format_findings` so every agent produces the same
MITRE ATLAS / OWASP LLM / NIST AI RMF tagged output.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Structured finding schema
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CorrelationFinding:
    """A single multi-signal detection result.

    Every detection tool maps its correlated rows into one or more of these so
    the rendered output (and the tags agents must preserve verbatim) is uniform.
    """

    rule_id: str
    title: str
    severity: str  # "High" | "Medium" | "Low"
    signals_fused: list[str]
    entities: dict[str, str | None]  # user, ip, model, agent, session, prompt_sha256
    attempt_count: int
    threshold: int
    window: str  # e.g. "10m", "1h", "7d", "14d"
    mitre_atlas: list[str] = field(default_factory=list)
    owasp_llm: list[str] = field(default_factory=list)
    nist_ai_rmf: list[str] = field(default_factory=list)
    ir_playbook: str = ""
    recommended_action: str = ""
    confidence: str = "Medium"  # "High" | "Medium" | "Low"
    degraded: bool = False
    data_caveats: list[str] = field(default_factory=list)


def _entities_summary(entities: dict[str, str | None]) -> str:
    """Render the non-empty entity fields as a compact ``key=value`` string."""
    parts = [f"{k}={v}" for k, v in entities.items() if v]
    return ", ".join(parts) if parts else "—"


def _md_cell(value: object) -> str:
    """Escape a value for use inside a Markdown table cell."""
    return str(value).replace("|", "\\|")


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def rows_to_markdown(rows: list[dict]) -> str:
    """Format a list of dicts as a GitHub-Flavoured Markdown table.

    Returns ``"No results found."`` when *rows* is empty. Shared by the new
    detection tool modules (the three original tool modules keep their own copy).
    """
    if not rows:
        return "No results found."
    headers = list(rows[0].keys())
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        cells = [_md_cell(row.get(h, "")) for h in headers]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def format_findings(findings: list[CorrelationFinding]) -> str:
    """Render correlation findings as a summary table plus per-finding detail.

    Returns ``"No correlated findings."`` when *findings* is empty (the parallel
    of ``"No results found."`` so it reads the same way to an agent).
    """
    if not findings:
        return "No correlated findings."

    summary_header = (
        "| Rule ID | Title | Severity | Confidence | Entities | "
        "MITRE ATLAS | OWASP LLM | IR Playbook |"
    )
    summary_sep = "| --- | --- | --- | --- | --- | --- | --- | --- |"
    summary_rows = [summary_header, summary_sep]
    for f in findings:
        summary_rows.append(
            "| "
            + " | ".join(
                [
                    _md_cell(f.rule_id),
                    _md_cell(f.title),
                    _md_cell(f.severity),
                    _md_cell(f.confidence),
                    _md_cell(_entities_summary(f.entities)),
                    _md_cell(", ".join(f.mitre_atlas) or "—"),
                    _md_cell(", ".join(f.owasp_llm) or "—"),
                    _md_cell(f.ir_playbook or "—"),
                ]
            )
            + " |"
        )

    blocks = ["\n".join(summary_rows)]
    for f in findings:
        detail = [
            f"### {f.rule_id} — {f.title}",
            f"- **Severity:** {f.severity}  |  **Confidence:** {f.confidence}",
            f"- **Signals fused:** {', '.join(f.signals_fused) or '—'}",
            f"- **Observed:** {f.attempt_count} (threshold {f.threshold}) over {f.window}",
            f"- **Entities:** {_entities_summary(f.entities)}",
            f"- **MITRE ATLAS:** {', '.join(f.mitre_atlas) or '—'}  |  "
            f"**OWASP LLM:** {', '.join(f.owasp_llm) or '—'}  |  "
            f"**NIST AI RMF:** {', '.join(f.nist_ai_rmf) or '—'}",
            f"- **IR Playbook:** {f.ir_playbook or '—'}",
            f"- **Recommended action:** {f.recommended_action or '—'}",
        ]
        if f.degraded and f.data_caveats:
            detail.append("> Data caveats: " + "; ".join(f.data_caveats))
        blocks.append("\n".join(detail))

    return "\n\n".join(blocks)


# ---------------------------------------------------------------------------
# Input sanitisation for KQL string literals
# ---------------------------------------------------------------------------

_FORBIDDEN_CHARS = ("'", '"', ";", "|", "\\", "\n", "\r", "`")

_LITERAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "upn": re.compile(r"^[A-Za-z0-9._%+\-@]+$"),
    "sha256": re.compile(r"^[A-Fa-f0-9]{64}$"),
    "status": re.compile(r"^\d{3}$"),
    "generic": re.compile(r"^[A-Za-z0-9._\-:/@ ]{1,128}$"),
}


def _sanitize_literal(value: str, kind: str = "generic") -> str:
    """Validate a user/agent-supplied value before it is interpolated into a
    hardcoded KQL template as a string literal.

    Raises ``ValueError`` (matching the ``_guard_kql`` raise style) if the value
    contains characters that could break out of a string literal or fails the
    allow-list for *kind* (``upn``, ``ip``, ``sha256``, ``status``, ``generic``).
    """
    value = value.strip()
    if not value:
        return value

    if any(ch in value for ch in _FORBIDDEN_CHARS):
        raise ValueError(f"Invalid {kind} literal: forbidden character")

    if kind == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"Invalid {kind} literal: not an IP address") from exc
        return value

    pattern = _LITERAL_PATTERNS.get(kind, _LITERAL_PATTERNS["generic"])
    if not pattern.match(value):
        raise ValueError(f"Invalid {kind} literal: failed allow-list")
    return value
