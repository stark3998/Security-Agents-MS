// src/components/docs/docsData.tsx
// Structured content for the in-app documentation: agent metadata, data-flow
// diagram specs, and reference tables. Kept as data so the Docs page can render
// it consistently and build a searchable index from it.

import type { FlowEdge, FlowNode, Tone } from "./FlowDiagram";

export interface AgentDoc {
  id: string;
  name: string;
  tone: Tone;
  purpose: string;
  input: string;
  output: string;
  tools: string[];
  steps: string[];
  tags?: string;
}

export const AGENTS: AgentDoc[] = [
  {
    id: "orchestrator",
    name: "OrchestratorAgent",
    tone: "orchestrator",
    purpose:
      "The single entry agent. Classifies the analyst's request, delegates to the right specialists (or fans out via an orchestration), preserves every technique tag, and synthesises one final report. Runs behind audit + prompt-injection-guard middleware.",
    input: "The analyst's chat message (plus the active project's data bundle).",
    output: "A Markdown report: Executive Summary + Findings table + Recommended Actions.",
    tools: [
      "call_triage_agent",
      "call_ai_runtime_agent",
      "call_correlation_agent",
      "call_threat_intel_agent",
      "call_remediation_agent",
      "call_quality_agent",
      "run_parallel_investigation",
      "run_investigation_pipeline",
      "run_alert_handoff",
      "run_severity_debate",
      "run_threat_hunt",
    ],
    steps: [
      "Classify the request against the routing rules in orchestrator.md.",
      "Delegate to specialists (each exposed as a tool via as_tool) in the right order, or fan out via an orchestration builder.",
      "Collect every specialist's findings, preserving MITRE ATLAS / OWASP LLM / NIST AI RMF / IR-playbook tags verbatim.",
      "Hand the draft to RemediationAgent then QualityAgent for guidance and polish.",
      "Stream the synthesised report back to the browser as agent_message chunks, then a final done event.",
    ],
    tags: "router, orchestration, sequential, concurrent, handoff, groupchat, magentic",
  },
  {
    id: "triage",
    name: "TriageAgent",
    tone: "triage",
    purpose:
      "First specialist in an identity investigation. Fetches Entra ID sign-in events, security alerts, MFA events, and privilege-audit logs, then classifies each as True Positive / False Positive / Requires Investigation.",
    input: "A plain-English investigation task from the Orchestrator.",
    output: "A Markdown table: Alert ID | Time | Rule | Impacted Entity | Action Taken | Verdict.",
    tools: [
      "get_signin_logs_for_range",
      "safe_query_signin_logs",
      "query_security_alerts",
      "query_mfa_events",
      "get_privilege_audit_logs",
      "query_genai_content",
      "query_azure_diagnostics",
      "query_apim_logs",
    ],
    steps: [
      "FETCH — pick the right tool for the request (sign-ins, alerts, MFA, privilege audit).",
      "ANALYZE — extract impacted entities (UPN, IP, host) and mitigating factors.",
      "CLASSIFY — assign a verdict using detection patterns (impossible travel, brute force, MFA fatigue, suspicious admin action).",
      "Return the classified table to the Orchestrator, which routes to ThreatIntel or AIRuntime next.",
    ],
    tags: "identity, sign-in, entra, mfa, brute force, impossible travel, privilege",
  },
  {
    id: "ai_runtime",
    name: "AIRuntimeAgent",
    tone: "ai_runtime",
    purpose:
      "Detects threats against generative-AI workloads — prompt injection, jailbreaks, content-safety abuse, cost/rate abuse, coordinated prompt campaigns, and malicious models. Owns rules AITD-001/002/003/005/006.",
    input: "An AI-runtime detection task from the Orchestrator.",
    output: "A Markdown findings table with MITRE ATLAS | OWASP LLM | NIST AI RMF | IR-playbook tags.",
    tools: [
      "detect_prompt_injection",
      "detect_content_safety_burst",
      "detect_rate_limit_cost_abuse",
      "detect_coordinated_prompt_attack",
      "detect_malicious_ai_model",
      "query_genai_content",
      "query_azure_diagnostics",
      "query_apim_logs",
    ],
    steps: [
      "Run the detect_* rule tools matching the request (all five for a broad AI hunt).",
      "Each rule queries single-table KQL per signal arm and correlates + thresholds in Python.",
      "Pivot between rules (e.g. injection → coordinated-attack; malicious model → pull file hash).",
      "Preserve tags verbatim; mark findings degraded when a preview signal is unavailable.",
    ],
    tags: "prompt injection, jailbreak, content safety, cost abuse, malicious model, atlas, owasp llm",
  },
  {
    id: "correlation",
    name: "CorrelationAgent",
    tone: "correlation",
    purpose:
      "Fuses signals across identity, AI-runtime telemetry, Defender XDR, and threat intelligence to surface multi-domain threats no single source reveals. Owns rules AITD-004/007/008/009.",
    input: "A cross-signal correlation task from the Orchestrator.",
    output: "A Markdown findings table stating the signals fused and the join key.",
    tools: [
      "correlate_anomalous_source_ip",
      "correlate_compromised_account",
      "correlate_app_telemetry_defender",
      "correlate_threat_intel_ip",
      "safe_query_signin_logs",
      "query_security_alerts",
    ],
    steps: [
      "Run the correlate_* tools matching the request (all four for 'correlate all signals').",
      "Always state which signals were fused and the join key (user, IP, entity, or prompt hash).",
      "Chain detections: a threat-intel IP hit → anomalous source IP → app-telemetry × Defender.",
      "Return correlated findings for enrichment and remediation.",
    ],
    tags: "correlation, cross-signal, defender, threat intel, compromised account",
  },
  {
    id: "threat_intel",
    name: "ThreatIntelAgent",
    tone: "threat_intel",
    purpose:
      "Enriches findings with threat intelligence — Entra ID risk scores, Sentinel TI indicators, and open Sentinel incidents.",
    input: "The upstream findings (typically Triage or Correlation output).",
    output: "The findings extended with Risk Score | TI Match | Confidence | Priority.",
    tools: [
      "get_risky_users_summary",
      "get_threat_intel_indicators",
      "list_open_incidents",
      "query_threat_intel_indicators_table",
    ],
    steps: [
      "Extract entities (UPNs, IPs) from the upstream findings text.",
      "Check Identity Protection risk for involved users.",
      "Look up each suspicious IP/domain against TI indicators and open Sentinel incidents.",
      "Return enriched, prioritised findings to the Orchestrator.",
    ],
    tags: "threat intelligence, risky users, sentinel, indicators, incidents",
  },
  {
    id: "remediation",
    name: "RemediationAgent",
    tone: "remediation",
    purpose:
      "Produces read-only remediation recommendations (containment / short-term / hardening). Read-only by default; behind a feature flag it carries approval-gated write tools that pause for analyst approval.",
    input: "Confirmed True-Positive findings from the Orchestrator.",
    output: "A tiered, numbered action list — every action marked 'REQUIRES HUMAN APPROVAL'.",
    tools: ["(none by default)", "disable_user_account*", "isolate_device*", "revoke_sessions*"],
    steps: [
      "For each confirmed finding, propose immediate containment, short-term remediation, and long-term hardening.",
      "Never execute writes by default — the fleet is read-only by policy.",
      "When ENABLE_APPROVAL_REMEDIATION is set, write tools require analyst approval (an approval_required event).",
    ],
    tags: "remediation, containment, approval, read-only, hardening",
  },
  {
    id: "quality",
    name: "QualityAgent",
    tone: "quality",
    purpose:
      "Final review step. Deduplicates findings, corrects misclassified verdicts, adds confidence scores, and rewrites jargon for an executive audience.",
    input: "The combined draft report from the upstream agents.",
    output: "The polished final Markdown report emitted as the done event.",
    tools: ["(none — pure reasoning)"],
    steps: [
      "Remove duplicate findings and correct verdicts.",
      "Ensure every finding has a verdict and rationale.",
      "Add High/Medium/Low confidence based on corroboration; rewrite for clarity.",
    ],
    tags: "quality, review, dedupe, confidence, executive summary",
  },
  {
    id: "manager",
    name: "ManagerAgent",
    tone: "manager",
    purpose:
      "A neutral facilitator used only by the GroupChat and Magentic orchestrations — it selects the next speaker and decides when the investigation has enough evidence to conclude.",
    input: "The running orchestration conversation.",
    output: "Speaker-selection / planning decisions inside the orchestration.",
    tools: ["(none — coordination only)"],
    steps: [
      "In a severity debate (GroupChat), pick who speaks next each round, capped at four rounds.",
      "In a threat hunt (Magentic), plan and delegate across specialists until the hunt concludes.",
    ],
    tags: "manager, groupchat, magentic, facilitator",
  },
];

// --------------------------------------------------------------------------- diagrams

// Architecture uses auto-layout: col/row grid (see the section for grid spacing).
export const architectureNodes: FlowNode[] = [
  { id: "browser", label: "Browser", sub: "React + MSAL", col: 0, row: 2, tone: "browser" },
  { id: "api", label: "FastAPI", sub: "JWT + SSE", col: 1, row: 2, tone: "api" },
  { id: "orch", label: "Orchestrator", sub: "Agent Framework", col: 2, row: 2, tone: "orchestrator" },
  { id: "triage", label: "Triage", col: 3, row: 0, w: 130, h: 44, tone: "triage" },
  { id: "airuntime", label: "AI Runtime", col: 3, row: 1, w: 130, h: 44, tone: "ai_runtime" },
  { id: "correlation", label: "Correlation", col: 3, row: 2, w: 130, h: 44, tone: "correlation" },
  { id: "threat", label: "Threat Intel", col: 3, row: 3, w: 130, h: 44, tone: "threat_intel" },
  { id: "remquality", label: "Remediation + Quality", col: 3, row: 4, w: 160, h: 44, tone: "quality" },
];

export const architectureEdges: FlowEdge[] = [
  { from: "browser", to: "api", label: "POST /api/chat" },
  { from: "api", to: "orch", label: "run(stream)" },
  { from: "orch", to: "triage" },
  { from: "orch", to: "airuntime" },
  { from: "orch", to: "correlation" },
  { from: "orch", to: "threat" },
  { from: "orch", to: "remquality" },
];

export const lifecycleNodes: FlowNode[] = [
  { id: "msg", label: "User message", cx: 90, cy: 60, tone: "browser" },
  { id: "jwt", label: "Validate JWT", sub: "Entra ID", cx: 300, cy: 60, tone: "api" },
  { id: "bundle", label: "Resolve project", sub: "client bundle", cx: 510, cy: 60, tone: "api" },
  { id: "run", label: "orchestrator.run", sub: "stream = True", cx: 720, cy: 60, tone: "orchestrator" },
  { id: "translate", label: "Translate Content", sub: "event bridge", cx: 720, cy: 165, tone: "default" },
  { id: "sse", label: "SSE events", sub: "5 + approval", cx: 470, cy: 165, tone: "data" },
  { id: "ui", label: "UI renders", sub: "trace + report", cx: 200, cy: 165, tone: "browser" },
];

export const lifecycleEdges: FlowEdge[] = [
  { from: "msg", to: "jwt" },
  { from: "jwt", to: "bundle" },
  { from: "bundle", to: "run" },
  { from: "run", to: "translate" },
  { from: "translate", to: "sse", label: "yield" },
  { from: "sse", to: "ui", label: "stream" },
];

/** Build a compact left-to-right auto-layout flow for a single agent. */
export function agentFlow(agent: AgentDoc): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const toolCount = agent.tools.filter((t) => !t.startsWith("(")).length;
  const nodes: FlowNode[] = [
    { id: "orch", label: "Orchestrator", col: 0, row: 0, w: 140, tone: "orchestrator" },
    { id: "agent", label: agent.name.replace("Agent", ""), sub: "agent", col: 1, row: 0, w: 150, tone: agent.tone },
    {
      id: "tools",
      label: toolCount > 0 ? `${toolCount} tools` : "reasoning",
      sub: toolCount > 0 ? "single-table KQL / API" : "no tools",
      col: 2,
      row: 0,
      w: 160,
      tone: agent.tone,
    },
    { id: "out", label: "Findings", sub: "tagged Markdown", col: 3, row: 0, w: 150, tone: "default" },
  ];
  const edges: FlowEdge[] = [
    { from: "orch", to: "agent", label: "task" },
    { from: "agent", to: "tools", label: "invoke" },
    { from: "tools", to: "out", label: "results" },
  ];
  return { nodes, edges };
}

// --------------------------------------------------------------------------- reference tables

export const SSE_EVENTS: { type: string; payload: string; meaning: string }[] = [
  { type: "agent_transfer", payload: "{ from, to }", meaning: "The Orchestrator delegated to a specialist." },
  { type: "tool_call", payload: "{ tool, args }", meaning: "An agent invoked a data / detection tool." },
  { type: "tool_result", payload: "{ tool, result_summary }", meaning: "A tool returned (summarised)." },
  { type: "approval_required", payload: "{ tool, args }", meaning: "An approval-gated remediation tool is awaiting analyst sign-off." },
  { type: "agent_message", payload: "{ text }", meaning: "A streaming chunk of the report text." },
  { type: "done", payload: "{ response }", meaning: "The full final Markdown report." },
];

export const DATA_SOURCES: { name: string; via: string; used: string }[] = [
  { name: "Entra ID sign-ins & audit", via: "Microsoft Graph", used: "Triage, ThreatIntel" },
  { name: "Log Analytics (KQL tables)", via: "azure-monitor-query", used: "Triage, AIRuntime, Correlation" },
  { name: "Microsoft Sentinel", via: "Sentinel REST API", used: "ThreatIntel" },
  { name: "Microsoft Defender XDR", via: "Advanced Hunting", used: "AIRuntime, Correlation" },
  { name: "App Insights / APIM logs", via: "Log Analytics", used: "AIRuntime" },
];

export const DETECTIONS: { id: string; title: string; agent: string; atlas: string; owasp: string }[] = [
  { id: "AITD-001", title: "Prompt Injection / Jailbreak", agent: "AIRuntime", atlas: "AML.T0051, T0054", owasp: "LLM01" },
  { id: "AITD-002", title: "Content Safety Burst", agent: "AIRuntime", atlas: "—", owasp: "LLM01, LLM02" },
  { id: "AITD-003", title: "Rate-Limit / Cost Abuse", agent: "AIRuntime", atlas: "AML.T0034", owasp: "—" },
  { id: "AITD-004", title: "Anomalous Source IP for AI User", agent: "Correlation", atlas: "AML.T0024", owasp: "—" },
  { id: "AITD-005", title: "Coordinated Prompt Attack", agent: "AIRuntime", atlas: "AML.T0051", owasp: "LLM01" },
  { id: "AITD-006", title: "Malicious AI Model", agent: "AIRuntime", atlas: "AML.T0010, T0020", owasp: "LLM05" },
  { id: "AITD-007", title: "Compromised Account", agent: "Correlation", atlas: "—", owasp: "LLM06" },
  { id: "AITD-008", title: "App Telemetry × Defender", agent: "Correlation", atlas: "(from alert)", owasp: "—" },
  { id: "AITD-009", title: "Threat-Intel IP Correlation", agent: "Correlation", atlas: "AML.T0024", owasp: "—" },
];

export interface Capability {
  name: string;
  /** One-line summary of the capability. */
  what: string;
  /** How the framework mechanic actually works. */
  how: string;
  /** Concrete, grounded example of how this fleet uses it. */
  example: string;
  /** Key Agent Framework API symbol for the capability. */
  api: string;
}

export const CAPABILITIES: Capability[] = [
  {
    name: "Agents & Tools",
    what: "Instruction-driven personas built from one FoundryChatClient; plain Python functions become callable tools.",
    how: "client.as_agent(name=, instructions=, tools=[…]) binds a Foundry model to a system prompt. Any Python callable passed in tools is auto-wrapped as a FunctionTool the model can invoke with typed arguments — no schema boilerplate.",
    example: "All 8 agents in registry.py are built this way. TriageAgent gets 8 KQL/Graph tools (get_signin_logs_for_range, query_security_alerts, query_mfa_events…); QualityAgent gets none and is pure reasoning.",
    api: "client.as_agent(name=, instructions=, tools=[…])",
  },
  {
    name: "Orchestrations",
    what: "Sequential, Concurrent, Handoff, GroupChat, and Magentic multi-agent patterns.",
    how: "Each builder composes agents into a runnable Workflow and controls who speaks and when: Sequential chains a shared conversation, Concurrent fans out in parallel, Handoff routes to one specialist, GroupChat debates under a manager, Magentic plans dynamically.",
    example: "The orchestrator exposes all five as tools: run_parallel_investigation (Concurrent: Triage+AIRuntime+Correlation+ThreatIntel), run_investigation_pipeline (Sequential: Triage→ThreatIntel→Quality), run_alert_handoff, run_severity_debate (GroupChat under ManagerAgent), and run_threat_hunt (Magentic).",
    api: "ConcurrentBuilder(participants=[…]).build()",
  },
  {
    name: "Workflows (graphs)",
    what: "Explicit executor + edge graphs with conditional routing and fan-out / fan-in.",
    how: "WorkflowBuilder wires @executor nodes with add_edge(condition=), add_fan_out_edges, and add_fan_in_edges. A typed WorkflowContext passes messages between nodes and yields the final output — full control beyond the packaged orchestrations.",
    example: "workflows/investigation_graph.py models a severity-routed investigation: fan out to specialists, then fan in to a single merged report, with edges gated on the triage verdict.",
    api: "WorkflowBuilder(start_executor=…)",
  },
  {
    name: "Tool approval & Middleware",
    what: "Approval-gated tools plus audit, security-guard, and retry middleware.",
    how: "@tool(approval_mode=\"always_require\") marks a FunctionTool to pause for a human decision before running. AgentMiddleware / FunctionMiddleware wrap every run and tool call via async process(context, call_next).",
    example: "OrchestratorAgent runs AuditLoggingMiddleware + SecurityGuardMiddleware. Write actions in remediation_tools.py (APPROVAL_GATED_TOOLS) are approval-gated and emit an approval_required SSE event the UI renders as a prompt.",
    api: "@tool(approval_mode=\"always_require\")",
  },
  {
    name: "Memory & Context",
    what: "Per-incident memory injected into each run via a ContextProvider.",
    how: "A ContextProvider's before_run / after_run hooks read and write state, injecting prior context as messages so an agent 'remembers' earlier turns for the same entity or incident.",
    example: "agents/memory.py provides incident memory keyed per project/incident — Cosmos-backed in production, in-memory locally — so a repeat investigation of the same account carries forward prior findings.",
    api: "ContextProvider.before_run / after_run",
  },
  {
    name: "MCP",
    what: "Consume external MCP tool servers, or expose the fleet as one.",
    how: "MCPStreamableHTTPTool / MCPStdioTool attach a remote server's tools to an agent; agent.as_mcp_server(…) publishes the fleet's own tools to other MCP clients.",
    example: "When ENABLE_MCP_THREAT_INTEL + MCP_THREAT_INTEL_URL are set, agents/mcp.py adds a remote threat-intel MCP tool to the ThreatIntelAgent (wired in registry._threat_intel_tools).",
    api: "MCPStreamableHTTPTool(name, url, allowed_tools=)",
  },
  {
    name: "A2A",
    what: "Call — or be called by — agents in another process or organisation.",
    how: "A2AAgent(url=, name=) wraps a remote agent behind the same run interface; .as_tool() turns it into an ordinary delegation tool the orchestrator can invoke.",
    example: "With ENABLE_REMOTE_SOC_A2A + REMOTE_SOC_A2A_URL, agents/a2a.py exposes a partner-SOC agent as an orchestrator tool via remote_soc_as_tool (registry._remote_soc_tools).",
    api: "A2AAgent(url=…).as_tool()",
  },
  {
    name: "HITL & Checkpointing",
    what: "Pause for human approval; persist and resume long investigations.",
    how: "InMemoryCheckpointStorage snapshots workflow state at each superstep; wf.run(checkpoint_storage=, checkpoint_id=) resumes from a saved checkpoint. Human-in-the-loop pauses on an approval-gated tool until a decision arrives.",
    example: "workflows/hitl_checkpoint.py checkpoints a multi-step investigation and resumes it from the earliest checkpoint; the approval_required event holds remediation until an analyst approves.",
    api: "wf.run(checkpoint_storage=, checkpoint_id=)",
  },
  {
    name: "Observability",
    what: "OpenTelemetry traces for agent runs, tool calls, and workflows.",
    how: "enable_instrumentation() emits OTel spans for every agent turn, tool invocation, and workflow step, exportable to Azure Monitor / Application Insights.",
    example: "agents/observability.py wires instrumentation behind the ENABLE_OBSERVABILITY flag, so a single 'correlate all signals' request is traceable end to end across all four specialists.",
    api: "enable_instrumentation()",
  },
  {
    name: "Evaluation",
    what: "Deterministic detection scoring plus Foundry Evals for report quality.",
    how: "Framework evaluators score agent output against expected results — combine rule-based checks for precision with model-graded Foundry Evals for qualitative report quality.",
    example: "agents/evaluation.py scores AI-runtime detections (AITD-001…009) deterministically and grades the final report's quality with Foundry Evals.",
    api: "Foundry Evals evaluators",
  },
  {
    name: "DevUI & Hosting",
    what: "Local developer UI; Azure Functions / Durable Task / A2A hosting for scheduled hunts.",
    how: "devui.serve(entities=, port=) launches a local chat + trace UI for iterating on agents; hosting adapters run the same agents as serverless, durable, or A2A endpoints.",
    example: "agents/devui.py serves the fleet locally for debugging; hosting/scheduled_hunt.py runs a recurring threat hunt (e.g. an Azure Functions timer / Durable Task).",
    api: "devui.serve(entities=, port=)",
  },
];
