# src/services/hunt_runner.py
"""HuntRunner — drives the iterative hypothesis-driven threat hunt loop.

Yields typed dicts consumed by the SSE endpoint. Every tool call is made
directly (no agent framework) so the runner works without any Azure
connectivity when LOCAL_MODE fixtures are active.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncGenerator

from ..models.hunt import HuntSession, HypothesisRecord
from ..tools.ai_runtime_tools import (
    detect_content_safety_burst,
    detect_coordinated_prompt_attack,
    detect_malicious_ai_model,
    detect_prompt_injection,
    detect_rate_limit_cost_abuse,
)
from ..tools.correlation_tools import (
    correlate_anomalous_source_ip,
    correlate_app_telemetry_defender,
    correlate_compromised_account,
    correlate_threat_intel_ip,
)
from ..tools.hunt_detection_tools import (
    detect_ai_resource_provisioning_anomaly,
    detect_bulk_export_anomaly,
    detect_model_registry_manipulation,
    detect_oauth_consent_phishing,
    detect_sensitive_prompt_exfil,
    detect_service_principal_anomaly,
    detect_subscription_privilege_escalation,
    detect_token_replay_impossible_travel,
)
from ..tools.hunt_tools import conclude_hunt, evaluate_hypothesis, generate_hypothesis

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tool registry — maps string names that generate_hypothesis may return in
# signals_to_query to the actual async callable. Names not present are skipped.
# ---------------------------------------------------------------------------

TOOL_REGISTRY: dict[str, Any] = {
    "detect_service_principal_anomaly": detect_service_principal_anomaly,
    "detect_oauth_consent_phishing": detect_oauth_consent_phishing,
    "detect_token_replay_impossible_travel": detect_token_replay_impossible_travel,
    "detect_bulk_export_anomaly": detect_bulk_export_anomaly,
    "detect_sensitive_prompt_exfil": detect_sensitive_prompt_exfil,
    "detect_ai_resource_provisioning_anomaly": detect_ai_resource_provisioning_anomaly,
    "detect_subscription_privilege_escalation": detect_subscription_privilege_escalation,
    "detect_model_registry_manipulation": detect_model_registry_manipulation,
    "correlate_anomalous_source_ip": correlate_anomalous_source_ip,
    "correlate_compromised_account": correlate_compromised_account,
    "correlate_app_telemetry_defender": correlate_app_telemetry_defender,
    "correlate_threat_intel_ip": correlate_threat_intel_ip,
    "detect_prompt_injection": detect_prompt_injection,
    "detect_content_safety_burst": detect_content_safety_burst,
    "detect_rate_limit_cost_abuse": detect_rate_limit_cost_abuse,
    "detect_coordinated_prompt_attack": detect_coordinated_prompt_attack,
    "detect_malicious_ai_model": detect_malicious_ai_model,
}

_MAX_ITERATIONS = 5

# ---------------------------------------------------------------------------
# IOC extraction patterns
# ---------------------------------------------------------------------------

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_MODEL_RE = re.compile(
    r"\b(?:gpt-[a-z0-9\-]+|llama-[a-z0-9\-]+|phi-[a-z0-9\-]+)\b",
    re.IGNORECASE,
)


def _parse_tool_result(markdown: str) -> tuple[int, str]:
    """Return ``(finding_count, severity)`` extracted from tool Markdown output.

    finding_count counts ``###`` headers or lines starting with ``**AITD``.
    severity is the value after the first ``**Severity:**`` marker, or
    ``"Unknown"`` when absent.
    """
    finding_count = len(re.findall(r"^###\s", markdown, re.MULTILINE))
    if finding_count == 0:
        finding_count = len(re.findall(r"^\*\*AITD", markdown, re.MULTILINE))
    sev_match = re.search(r"\*\*Severity:\*\*\s*(\S+)", markdown)
    severity = sev_match.group(1) if sev_match else "Unknown"
    return finding_count, severity


class HuntRunner:
    """Drives the iterative hypothesis → evidence → evaluate loop.

    Usage::

        async for event in HuntRunner().run(objective):
            ...  # each event is a typed dict with a ``type`` key

    Events emitted per iteration (in order):
    ``hypothesis_generated`` → ``tool_called`` → ``tool_result`` →
    ``hypothesis_evaluated`` → ``ioc_discovered`` (×n).

    Framed by ``hunt_start`` at the beginning and ``hunt_concluded`` at the end.
    """

    async def run(self, objective: str) -> AsyncGenerator[dict[str, Any], None]:
        """Run the hunt loop for *objective*, yielding typed event dicts."""
        session_id = str(uuid.uuid4())

        yield {
            "type": "hunt_start",
            "session_id": session_id,
            "objective": objective,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        session = HuntSession(objective=objective)
        iocs: set[str] = set()
        confirmed_findings: list[str] = []
        current_objective = objective

        for iteration in range(1, _MAX_ITERATIONS + 1):
            # ----------------------------------------------------------------
            # Generate hypothesis
            # ----------------------------------------------------------------
            history_json = json.dumps([h.text for h in session.hypotheses])
            try:
                hypothesis_raw = await generate_hypothesis(
                    current_objective, history_json=history_json
                )
            except Exception as exc:
                logger.exception(
                    "generate_hypothesis raised at iteration %d", iteration
                )
                yield {
                    "type": "error",
                    "message": f"Hypothesis generation failed: {exc}",
                }
                break
            try:
                hypothesis_data: dict[str, Any] = json.loads(hypothesis_raw)
            except json.JSONDecodeError:
                logger.warning(
                    "generate_hypothesis returned non-JSON at iteration %d; stopping",
                    iteration,
                )
                break

            hypothesis_text: str = str(hypothesis_data.get("hypothesis", ""))
            signals_to_query: list[str] = list(
                hypothesis_data.get("signals_to_query", [])
            )
            rationale: str = str(hypothesis_data.get("rationale", ""))

            yield {
                "type": "hypothesis_generated",
                "iteration": iteration,
                "hypothesis": hypothesis_text,
                "signals_to_query": signals_to_query,
                "rationale": rationale,
            }

            # ----------------------------------------------------------------
            # Call tools for each signal present in the registry
            # ----------------------------------------------------------------
            evidence_list: list[str] = []

            for tool_name in signals_to_query:
                tool_fn = TOOL_REGISTRY.get(tool_name)
                if tool_fn is None:
                    logger.debug("Unknown tool %r — skipping", tool_name)
                    continue

                yield {
                    "type": "tool_called",
                    "iteration": iteration,
                    "tool": tool_name,
                }

                try:
                    result: str = await tool_fn()
                except Exception as exc:
                    logger.exception(
                        "Tool %r raised; continuing with empty evidence", tool_name
                    )
                    result = ""
                    yield {
                        "type": "tool_error",
                        "iteration": iteration,
                        "tool": tool_name,
                        "message": str(exc),
                    }

                finding_count, severity = _parse_tool_result(result)
                yield {
                    "type": "tool_result",
                    "iteration": iteration,
                    "tool": tool_name,
                    "finding_count": finding_count,
                    "severity": severity,
                    "summary": result[:200],
                }
                evidence_list.append(result)

            # ----------------------------------------------------------------
            # Evaluate hypothesis
            # ----------------------------------------------------------------
            combined_evidence = "\n\n".join(evidence_list)
            try:
                evaluation_raw = await evaluate_hypothesis(
                    hypothesis_text, evidence=combined_evidence
                )
            except Exception as exc:
                logger.exception(
                    "evaluate_hypothesis raised at iteration %d", iteration
                )
                yield {
                    "type": "error",
                    "message": f"Hypothesis evaluation failed: {exc}",
                }
                break
            try:
                evaluation_data: dict[str, Any] = json.loads(evaluation_raw)
            except json.JSONDecodeError:
                logger.warning(
                    "evaluate_hypothesis returned non-JSON at iteration %d", iteration
                )
                evaluation_data = {
                    "verdict": "insufficient",
                    "confidence": "Low",
                    "pivot_to": "",
                    "summary": "",
                }

            verdict: str = str(evaluation_data.get("verdict", "insufficient"))
            confidence: str = str(evaluation_data.get("confidence", "Low"))
            pivot_to: str = str(evaluation_data.get("pivot_to", ""))
            eval_summary: str = str(evaluation_data.get("summary", ""))

            session.hypotheses.append(
                HypothesisRecord(
                    text=hypothesis_text,
                    signals_tried=signals_to_query,
                    evidence_summary=eval_summary,
                    verdict=verdict,  # type: ignore[arg-type]
                    confidence=confidence,
                    pivot_to=pivot_to,
                )
            )
            if verdict in ("confirmed", "high"):
                confirmed_findings.append(hypothesis_text)

            yield {
                "type": "hypothesis_evaluated",
                "iteration": iteration,
                "verdict": verdict,
                "confidence": confidence,
                "pivot_to": pivot_to,
                "summary": eval_summary,
            }

            # ----------------------------------------------------------------
            # Extract IOCs from evidence collected this iteration
            # ----------------------------------------------------------------
            all_evidence = "\n".join(evidence_list)
            for ip in _IP_RE.findall(all_evidence):
                if ip not in iocs:
                    iocs.add(ip)
                    session.iocs_discovered.append({"type": "ip", "value": ip})
                    yield {"type": "ioc_discovered", "ioc_type": "ip", "value": ip, "context": f"Seen in iteration {iteration} evidence"}
            for email in _EMAIL_RE.findall(all_evidence):
                if email not in iocs:
                    iocs.add(email)
                    session.iocs_discovered.append({"type": "email", "value": email})
                    yield {
                        "type": "ioc_discovered",
                        "ioc_type": "email",
                        "value": email,
                        "context": f"Seen in iteration {iteration} evidence",
                    }
            for model_name in _MODEL_RE.findall(all_evidence):
                key = model_name.lower()
                if key not in iocs:
                    iocs.add(key)
                    session.iocs_discovered.append(
                        {"type": "model", "value": model_name}
                    )
                    yield {
                        "type": "ioc_discovered",
                        "ioc_type": "model",
                        "value": model_name,
                        "context": f"Model artifact seen in iteration {iteration}",
                    }

            # ----------------------------------------------------------------
            # Decide whether to continue
            # ----------------------------------------------------------------
            if verdict in ("confirmed", "high"):
                break
            if pivot_to:
                current_objective = pivot_to

        # ------------------------------------------------------------------
        # Conclude hunt
        # ------------------------------------------------------------------
        session.concluded = True
        try:
            report_markdown = await conclude_hunt(session.to_json())
        except Exception as exc:
            logger.exception("conclude_hunt raised")
            yield {"type": "error", "message": f"Hunt conclusion failed: {exc}"}
            return
        session.conclusion = report_markdown

        yield {
            "type": "hunt_concluded",
            "total_iterations": len(session.hypotheses),
            "findings_count": len(confirmed_findings),
            "ioc_count": len(iocs),
            "report_markdown": report_markdown,
        }
