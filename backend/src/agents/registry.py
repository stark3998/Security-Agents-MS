# src/agents/registry.py
"""Agent registry — creates and tears down all Azure AI Foundry agents at startup/shutdown."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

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
# Sub-agent runner (used by orchestrator routing tools)
# ---------------------------------------------------------------------------


async def _run_sub_agent(foundry: FoundryClient, agent_id: str, task: str) -> str:
    """Synchronously run a sub-agent thread and return the last agent message."""

    def _sync_run() -> str:
        from azure.ai.agents.models import MessageRole  # type: ignore[import-untyped]

        thread = foundry.agents.threads.create()
        foundry.agents.messages.create(
            thread_id=thread.id, role=MessageRole.USER, content=task
        )
        foundry.agents.runs.create_and_process(
            thread_id=thread.id, agent_id=agent_id
        )
        messages = foundry.agents.messages.list(thread_id=thread.id)
        for msg in messages:
            if msg.role == MessageRole.AGENT:
                for part in msg.content:
                    if hasattr(part, "text"):
                        return part.text.value  # type: ignore[no-any-return]
        return "No response from agent."

    return await asyncio.to_thread(_sync_run)


# ---------------------------------------------------------------------------
# AgentRegistry
# ---------------------------------------------------------------------------


class AgentRegistry:
    """Singleton that owns the lifecycle of all Foundry agents.

    Call ``initialize()`` on startup and ``cleanup()`` on shutdown.
    In ``LOCAL_MODE`` all agent IDs are synthetic and no SDK calls are made.
    """

    _AGENT_NAMES = [
        "triage",
        "threat_intel",
        "correlation",
        "ai_runtime",
        "remediation",
        "quality",
        "orchestrator",
    ]

    def __init__(self, foundry: FoundryClient, settings: Settings) -> None:
        self._foundry = foundry
        self._settings = settings
        self._agent_ids: dict[str, str] = {}

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def initialize(self) -> None:
        """Create all agents.  In LOCAL_MODE, assign mock IDs."""
        if self._settings.LOCAL_MODE:
            for name in self._AGENT_NAMES:
                self._agent_ids[name] = f"mock-{name}-id"
            logger.warning("LOCAL MODE ACTIVE — authentication disabled; using mock agent IDs")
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
            get_incident_detail,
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

        triage_tools = [
            get_signin_logs_for_range,
            safe_query_signin_logs,
            query_security_alerts,
            query_mfa_events,
            get_privilege_audit_logs,
            query_genai_content,
            query_azure_diagnostics,
            query_apim_logs,
        ]
        threat_intel_tools = [
            get_risky_users_summary,
            get_threat_intel_indicators,
            list_open_incidents,
            query_threat_intel_indicators_table,
        ]
        ai_runtime_tools = [
            detect_prompt_injection,
            detect_content_safety_burst,
            detect_rate_limit_cost_abuse,
            detect_coordinated_prompt_attack,
            detect_malicious_ai_model,
            query_genai_content,
            query_azure_diagnostics,
            query_apim_logs,
        ]
        correlation_tools = [
            correlate_anomalous_source_ip,
            correlate_compromised_account,
            correlate_app_telemetry_defender,
            correlate_threat_intel_ip,
            safe_query_signin_logs,
            query_security_alerts,
        ]
        remediation_tools: list = []  # read-only advisor — no tools needed
        quality_tools: list = []

        triage_id = await self._create_agent("triage", triage_tools)
        threat_id = await self._create_agent("threat_intel", threat_intel_tools)
        correlation_id = await self._create_agent("correlation", correlation_tools)
        ai_runtime_id = await self._create_agent("ai_runtime", ai_runtime_tools)
        remediation_id = await self._create_agent("remediation", remediation_tools)
        quality_id = await self._create_agent("quality", quality_tools)

        routing_tools = self._build_routing_tools(
            triage_id,
            threat_id,
            correlation_id,
            ai_runtime_id,
            remediation_id,
            quality_id,
        )
        await self._create_agent("orchestrator", routing_tools)

    async def cleanup(self) -> None:
        """Delete all registered agents from Foundry."""
        if self._settings.LOCAL_MODE:
            return
        for name, agent_id in self._agent_ids.items():
            try:
                await asyncio.to_thread(self._foundry.agents.delete_agent, agent_id)
                logger.info("Deleted agent %s (%s)", name, agent_id)
            except Exception as exc:
                logger.warning("Failed to delete agent %s: %s", name, exc)

    # ------------------------------------------------------------------
    # Public accessor
    # ------------------------------------------------------------------

    def get_id(self, name: str) -> str:
        """Return the Foundry agent ID for *name* (e.g. ``"orchestrator"``)."""
        return self._agent_ids[name]

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _create_agent(self, name: str, tools: list) -> str:
        """Create a single Foundry agent and store its ID."""
        from azure.ai.agents.models import FunctionTool  # type: ignore[import-untyped]

        display_name = name.replace("_", "-").title() + "Agent"

        agent = await asyncio.to_thread(
            self._foundry.agents.create_agent,
            model=self._foundry.model,
            name=display_name,
            instructions=load_prompt(name),
            tools=[FunctionTool(functions=tools)] if tools else [],
        )
        self._agent_ids[name] = agent.id
        logger.info("Created agent %s with id=%s", display_name, agent.id)
        return agent.id

    def _build_routing_tools(
        self,
        triage_id: str,
        threat_id: str,
        correlation_id: str,
        ai_runtime_id: str,
        remediation_id: str,
        quality_id: str,
    ) -> list:
        """Return a list of async callables the Orchestrator uses to delegate tasks."""
        foundry = self._foundry

        async def call_triage_agent(task: str) -> str:
            """Delegate sign-in log analysis and alert triage to the TriageAgent.

            task: the investigation request as a plain-English string.
            """
            return await _run_sub_agent(foundry, triage_id, task)

        async def call_threat_intel_agent(task: str) -> str:
            """Enrich security findings with threat intelligence using the ThreatIntelAgent.

            task: findings to enrich (typically the TriageAgent output).
            """
            return await _run_sub_agent(foundry, threat_id, task)

        async def call_correlation_agent(task: str) -> str:
            """Run cross-signal correlation (identity + AI runtime + Defender + TI) via the CorrelationAgent.

            task: the correlation/threat-hunting request as a plain-English string.
            """
            return await _run_sub_agent(foundry, correlation_id, task)

        async def call_ai_runtime_agent(task: str) -> str:
            """Detect AI-runtime threats (prompt injection, jailbreak, cost abuse, malicious models) via the AIRuntimeAgent.

            task: the AI-runtime threat-detection request as a plain-English string.
            """
            return await _run_sub_agent(foundry, ai_runtime_id, task)

        async def call_remediation_agent(task: str) -> str:
            """Get read-only remediation recommendations from the RemediationAgent.

            task: confirmed findings that need remediation guidance.
            """
            return await _run_sub_agent(foundry, remediation_id, task)

        async def call_quality_agent(task: str) -> str:
            """Have the QualityAgent review and polish the combined security report.

            task: the draft report combining findings from all agents.
            """
            return await _run_sub_agent(foundry, quality_id, task)

        async def run_parallel_investigation(task: str) -> str:
            """Fan out to Triage, AIRuntime, Correlation and ThreatIntel concurrently — use for "correlate all signals" / "run all detections" requests.

            Runs the four independent specialist agents at the same time and
            returns their briefs merged into one Markdown string (one section per
            agent). Follow this with RemediationAgent and QualityAgent.

            task: the investigation request as a plain-English string.
            """
            fan_out = {
                "TriageAgent": triage_id,
                "AIRuntimeAgent": ai_runtime_id,
                "CorrelationAgent": correlation_id,
                "ThreatIntelAgent": threat_id,
            }
            briefs = await asyncio.gather(
                *[_run_sub_agent(foundry, agent_id, task) for agent_id in fan_out.values()]
            )
            return "\n\n".join(
                f"## {label}\n\n{brief}"
                for label, brief in zip(fan_out.keys(), briefs)
            )

        return [
            call_triage_agent,
            call_threat_intel_agent,
            call_correlation_agent,
            call_ai_runtime_agent,
            call_remediation_agent,
            call_quality_agent,
            run_parallel_investigation,
        ]
