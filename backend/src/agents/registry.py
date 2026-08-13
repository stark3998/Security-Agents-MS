# src/agents/registry.py
"""Agent registry — builds the Foundry agent fleet from the Microsoft Agent Framework.

Agents are created client-side from a single ``FoundryChatClient`` via
``as_agent(...)``. The orchestrator delegates to specialists exposed as tools
(``as_tool``) and fans out via Agent Framework orchestrations (Concurrent/Sequential).
In ``LOCAL_MODE`` no agents are built; the chat route serves a fixture stream.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from ..clients.foundry_client import FoundryClient
from ..config import Settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Prompt loader
# ---------------------------------------------------------------------------


def load_prompt(name: str) -> str:
    """Read the Markdown prompt file for *name* from ``src/prompts/``."""
    path = Path(__file__).parent.parent / "prompts" / f"{name}.md"
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Concurrent fan-in helper
# ---------------------------------------------------------------------------


def _merge_outputs(labels: list[str], outputs: list[Any]) -> str:
    """Render a list of workflow outputs as one Markdown brief (one section each)."""
    sections: list[str] = []
    for i, out in enumerate(outputs):
        label = labels[i] if i < len(labels) else f"Agent {i + 1}"
        text = getattr(out, "text", None)
        if text is None:
            if isinstance(out, (list, tuple)):
                text = "\n\n".join(str(getattr(m, "text", m)) for m in out)
            else:
                text = str(out)
        sections.append(f"## {label}\n\n{text}")
    return "\n\n".join(sections)


# ---------------------------------------------------------------------------
# AgentRegistry
# ---------------------------------------------------------------------------


class AgentRegistry:
    """Owns the client-side agent fleet.

    Call ``initialize()`` on startup and ``cleanup()`` on shutdown. In
    ``LOCAL_MODE`` no agents are built (the chat route replays fixtures).
    """

    _AGENT_NAMES = [
        "triage",
        "threat_intel",
        "correlation",
        "ai_runtime",
        "remediation",
        "quality",
        "hunt",
        "orchestrator",
    ]

    def __init__(self, foundry: FoundryClient, settings: Settings) -> None:
        self._foundry = foundry
        self._settings = settings
        self._agents: dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def initialize(self) -> None:
        """Build the specialist agents and the orchestrator. No-op in LOCAL_MODE."""
        if self._settings.LOCAL_MODE:
            logger.warning("LOCAL MODE ACTIVE — no agents built; chat serves fixtures")
            return

        from ..tools.graph_tools import (
            get_privilege_audit_logs,
            get_risky_users_summary,
            get_signin_logs_for_range,
        )
        from ..tools.log_analytics_tools import (
            query_mfa_events,
            query_security_alerts,
            safe_query_signin_logs,
        )
        from ..tools.sentinel_tools import (
            get_incident_detail,  # noqa: F401 - reserved for future routes
            get_threat_intel_indicators,
            list_open_incidents,
        )
        from ..tools.ai_runtime_tools import (
            detect_content_safety_burst,
            detect_coordinated_prompt_attack,
            detect_malicious_ai_model,
            detect_prompt_injection,
            detect_rate_limit_cost_abuse,
            query_apim_logs,
            query_azure_diagnostics,
            query_genai_content,
        )
        from ..tools.correlation_tools import (
            correlate_anomalous_source_ip,
            correlate_app_telemetry_defender,
            correlate_compromised_account,
            correlate_threat_intel_ip,
            query_threat_intel_indicators_table,
        )
        from ..tools.hunt_tools import (
            conclude_hunt,
            evaluate_hypothesis,
            generate_hypothesis,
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
        from ..tools.catalog_tools import get_coverage_by_technique, list_detection_patterns

        client = self._foundry.chat_client

        # Handoff orchestration requires per-service-call history persistence on
        # every participant, so all specialists set the flag; it is harmless for
        # the other run paths (as_tool delegation, Sequential, Concurrent).
        triage = client.as_agent(
            name="TriageAgent",
            instructions=load_prompt("triage"),
            require_per_service_call_history_persistence=True,
            tools=[
                get_signin_logs_for_range,
                safe_query_signin_logs,
                query_security_alerts,
                query_mfa_events,
                get_privilege_audit_logs,
                query_genai_content,
                query_azure_diagnostics,
                query_apim_logs,
            ],
        )
        threat_intel = client.as_agent(
            name="ThreatIntelAgent",
            instructions=load_prompt("threat_intel"),
            require_per_service_call_history_persistence=True,
            tools=self._threat_intel_tools(
                get_risky_users_summary,
                get_threat_intel_indicators,
                list_open_incidents,
                query_threat_intel_indicators_table,
            ),
        )
        correlation = client.as_agent(
            name="CorrelationAgent",
            instructions=load_prompt("correlation"),
            require_per_service_call_history_persistence=True,
            tools=[
                correlate_anomalous_source_ip,
                correlate_compromised_account,
                correlate_app_telemetry_defender,
                correlate_threat_intel_ip,
                safe_query_signin_logs,
                query_security_alerts,
            ],
        )
        ai_runtime = client.as_agent(
            name="AIRuntimeAgent",
            instructions=load_prompt("ai_runtime"),
            require_per_service_call_history_persistence=True,
            tools=[
                detect_prompt_injection,
                detect_content_safety_burst,
                detect_rate_limit_cost_abuse,
                detect_coordinated_prompt_attack,
                detect_malicious_ai_model,
                query_genai_content,
                query_azure_diagnostics,
                query_apim_logs,
            ],
        )
        remediation = client.as_agent(
            name="RemediationAgent",
            instructions=load_prompt("remediation"),
            require_per_service_call_history_persistence=True,
            tools=self._remediation_tools(),
        )
        quality = client.as_agent(
            name="QualityAgent",
            instructions=load_prompt("quality"),
            require_per_service_call_history_persistence=True,
            tools=[],
        )
        # Neutral facilitator used as the manager for GroupChat and Magentic.
        manager = client.as_agent(
            name="ManagerAgent",
            instructions=(
                "You are the SecOps investigation manager. Coordinate the specialists: "
                "pick who should act next, keep the investigation on-task, and decide when "
                "enough evidence has been gathered to conclude. Be concise and decisive."
            ),
            tools=[],
        )
        hunt = client.as_agent(
            name="HuntAgent",
            instructions=load_prompt("hunt"),
            require_per_service_call_history_persistence=True,
            tools=[
                # Hypothesis loop tools
                generate_hypothesis,
                evaluate_hypothesis,
                conclude_hunt,
                # AI runtime signal gathering
                detect_prompt_injection,
                detect_content_safety_burst,
                detect_rate_limit_cost_abuse,
                detect_coordinated_prompt_attack,
                detect_malicious_ai_model,
                # Cross-signal correlation
                correlate_anomalous_source_ip,
                correlate_compromised_account,
                correlate_app_telemetry_defender,
                correlate_threat_intel_ip,
                # Identity / cloud detection (AITD-010..017)
                detect_service_principal_anomaly,
                detect_oauth_consent_phishing,
                detect_token_replay_impossible_travel,
                detect_bulk_export_anomaly,
                detect_sensitive_prompt_exfil,
                detect_ai_resource_provisioning_anomaly,
                detect_subscription_privilege_escalation,
                detect_model_registry_manipulation,
                # Single-signal readers
                query_genai_content,
                query_azure_diagnostics,
                query_apim_logs,
                safe_query_signin_logs,
                query_security_alerts,
                # Catalog discovery
                list_detection_patterns,
                get_coverage_by_technique,
            ],
        )

        orchestrator_tools = self._build_orchestrator_tools(
            triage, threat_intel, correlation, ai_runtime, remediation, quality, manager, hunt
        )
        from .middleware import AuditLoggingMiddleware, SecurityGuardMiddleware

        orchestrator = client.as_agent(
            name="OrchestratorAgent",
            instructions=load_prompt("orchestrator"),
            tools=orchestrator_tools,
            middleware=[AuditLoggingMiddleware(), SecurityGuardMiddleware()],
        )

        self._agents = {
            "triage": triage,
            "threat_intel": threat_intel,
            "correlation": correlation,
            "ai_runtime": ai_runtime,
            "remediation": remediation,
            "quality": quality,
            "hunt": hunt,
            "manager": manager,
            "orchestrator": orchestrator,
        }
        logger.info("Built %d agents", len(self._agents))

    async def cleanup(self) -> None:
        """Release agent references. Agents are client-side, so nothing is deleted server-side."""
        self._agents.clear()

    # ------------------------------------------------------------------
    # Public accessor
    # ------------------------------------------------------------------

    def get_agent(self, name: str) -> Any:
        """Return the built agent for *name* (e.g. ``"orchestrator"``)."""
        return self._agents[name]

    # ------------------------------------------------------------------
    # Feature-flagged tool wiring
    # ------------------------------------------------------------------

    def _threat_intel_tools(self, *base_tools: Any) -> list:
        """ThreatIntel tools, optionally adding a remote threat-intel MCP server."""
        tools = list(base_tools)
        s = self._settings
        if s.ENABLE_MCP_THREAT_INTEL and s.MCP_THREAT_INTEL_URL:
            from .mcp import build_threat_intel_mcp_tool

            tools.append(build_threat_intel_mcp_tool(s.MCP_THREAT_INTEL_URL))
            logger.info("MCP threat-intel tool enabled")
        return tools

    def _remediation_tools(self) -> list:
        """Read-only by default; approval-gated write tools when enabled."""
        if self._settings.ENABLE_APPROVAL_REMEDIATION:
            from ..tools.remediation_tools import APPROVAL_GATED_TOOLS

            logger.info("Approval-gated remediation tools enabled")
            return list(APPROVAL_GATED_TOOLS)
        return []

    def _remote_soc_tools(self) -> list:
        """An optional remote partner-SOC agent exposed over A2A as a delegation tool."""
        s = self._settings
        if s.ENABLE_REMOTE_SOC_A2A and s.REMOTE_SOC_A2A_URL:
            from .a2a import remote_soc_as_tool

            logger.info("Remote SOC A2A tool enabled")
            return [remote_soc_as_tool(s.REMOTE_SOC_A2A_URL)]
        return []

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_orchestrator_tools(
        self,
        triage: Any,
        threat_intel: Any,
        correlation: Any,
        ai_runtime: Any,
        remediation: Any,
        quality: Any,
        manager: Any,
        hunt: Any = None,
    ) -> list:
        """Return the orchestrator's toolset: specialist delegations + orchestrations."""
        from agent_framework.orchestrations import (
            ConcurrentBuilder,
            GroupChatBuilder,
            HandoffBuilder,
            MagenticBuilder,
            SequentialBuilder,
        )

        specialists = [
            triage.as_tool(
                name="call_triage_agent",
                arg_name="task",
                description="Delegate sign-in log analysis and alert triage to the TriageAgent.",
            ),
            threat_intel.as_tool(
                name="call_threat_intel_agent",
                arg_name="task",
                description="Enrich security findings with threat intelligence via the ThreatIntelAgent.",
            ),
            correlation.as_tool(
                name="call_correlation_agent",
                arg_name="task",
                description="Run cross-signal correlation (identity + AI runtime + Defender + TI) via the CorrelationAgent.",
            ),
            ai_runtime.as_tool(
                name="call_ai_runtime_agent",
                arg_name="task",
                description="Detect AI-runtime threats (prompt injection, jailbreak, cost abuse, malicious models) via the AIRuntimeAgent.",
            ),
            remediation.as_tool(
                name="call_remediation_agent",
                arg_name="task",
                description="Get read-only remediation recommendations from the RemediationAgent.",
            ),
            quality.as_tool(
                name="call_quality_agent",
                arg_name="task",
                description="Have the QualityAgent review and polish the combined security report.",
            ),
        ]
        # HuntAgent is optional — only wired when available (hunt=None in LOCAL_MODE tests)
        if hunt is not None:
            specialists.append(
                hunt.as_tool(
                    name="call_hunt_agent",
                    arg_name="task",
                    description=(
                        "Run a hypothesis-driven, adaptive threat hunt via the HuntAgent. "
                        "Use for structured IOC-led hunts, hypothesis-driven investigation, "
                        "or when 'hunt for X' with a specific target is given."
                    ),
                )
            )

        async def run_parallel_investigation(task: str) -> str:
            """Fan out to Triage, AIRuntime, Correlation and ThreatIntel concurrently — use for "correlate all signals" / "run all detections" requests.

            Runs the four specialists at the same time via an Agent Framework
            Concurrent orchestration and returns their briefs merged into one
            Markdown string (one section per agent). Follow this with
            RemediationAgent and QualityAgent.

            task: the investigation request as a plain-English string.
            """
            labels = ["TriageAgent", "AIRuntimeAgent", "CorrelationAgent", "ThreatIntelAgent"]
            workflow = ConcurrentBuilder(
                participants=[triage, ai_runtime, correlation, threat_intel]
            ).build()
            result = await workflow.run(task)
            return _merge_outputs(labels, result.get_outputs())

        async def run_investigation_pipeline(task: str) -> str:
            """Run the ordered Triage → ThreatIntel → Quality pipeline as a single Sequential orchestration.

            Use for "investigate and report" requests where each stage builds on
            the previous one's shared conversation. Returns the final report text.

            task: the investigation request as a plain-English string.
            """
            workflow = SequentialBuilder(
                participants=[triage, threat_intel, quality]
            ).build()
            result = await workflow.run(task)
            outputs = result.get_outputs()
            return _merge_outputs(["Report"], outputs[-1:]) if outputs else ""

        async def run_alert_handoff(task: str) -> str:
            """Route a single alert to the right specialist via a Handoff orchestration.

            Triage acts as the router and hands off to exactly one of AIRuntime,
            Correlation, or ThreatIntel based on the alert; control returns after
            the specialist responds. Use for "route this alert" / "who should own
            this alert" requests.

            task: the alert description as a plain-English string.
            """
            workflow = (
                HandoffBuilder(participants=[triage, ai_runtime, correlation, threat_intel])
                .with_start_agent(triage)
                .add_handoff(triage, [ai_runtime, correlation, threat_intel])
                .build()
            )
            result = await workflow.run(task)
            outputs = result.get_outputs()
            return _merge_outputs(["Handoff Result"], outputs[-1:]) if outputs else ""

        async def run_severity_debate(task: str) -> str:
            """Convene a moderated GroupChat severity debate among specialists.

            Triage, Correlation, and Quality deliberate under a manager that picks
            the next speaker each round. Use for contested severity / "get a second
            opinion" / "debate the risk" requests.

            task: the finding or incident to debate as a plain-English string.
            """
            workflow = (
                GroupChatBuilder(
                    participants=[triage, correlation, quality],
                    orchestrator_agent=manager,
                )
                .with_max_rounds(4)
                .build()
            )
            result = await workflow.run(task)
            outputs = result.get_outputs()
            return _merge_outputs(["Debate Outcome"], outputs[-1:]) if outputs else ""

        async def run_threat_hunt(task: str) -> str:
            """Run an open-ended Magentic threat hunt with HuntAgent as the primary hypothesis driver.

            HuntAgent drives the hypothesis chain; Triage, AIRuntime, Correlation, and
            ThreatIntel provide specialised signal gathering. The Magentic manager
            orchestrates until concluded. Use for broad "hunt for anything suspicious" /
            "proactive threat hunt" requests.

            task: the hunt objective as a plain-English string.
            """
            base_participants = [triage, ai_runtime, correlation, threat_intel]
            participants = ([hunt, *base_participants] if hunt is not None else base_participants)
            workflow = MagenticBuilder(
                participants=participants,
                manager_agent=manager,
            ).build()
            result = await workflow.run(task)
            outputs = result.get_outputs()
            return _merge_outputs(["Hunt Report"], outputs[-1:]) if outputs else ""

        return [
            *specialists,
            run_parallel_investigation,
            run_investigation_pipeline,
            run_alert_handoff,
            run_severity_debate,
            run_threat_hunt,
            *self._remote_soc_tools(),
        ]
