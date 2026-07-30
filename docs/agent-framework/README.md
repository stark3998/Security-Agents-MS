# Microsoft Agent Framework — Capability Reference

This is the hub for how the **SecOps Multi-Agent Fleet** uses the [Microsoft Agent
Framework](https://learn.microsoft.com/agent-framework/) (the `agent-framework-*`
Python packages). Each capability has a spoke page with the same structure:

1. **What it is** — the concept in one paragraph.
2. **When to use it / when not to** — decision guidance.
3. **Advantages / disadvantages** — trade-offs.
4. **How the framework does it** — the real API, with a minimal snippet.
5. **How our fleet uses it** — the concrete mapping to this codebase (security-themed).

> The fleet migrated from the low-level `azure-ai-agents` SDK to the Agent
> Framework. Agents are now created **client-side** from a single
> `FoundryChatClient` (see [foundry_client.py](../../backend/src/clients/foundry_client.py))
> — there are no server-managed agent resources to provision or delete.

## Capabilities

| # | Capability | Spoke | Status |
|---|------------|-------|--------|
| 1 | Overview & mental model | [01-overview.md](01-overview.md) | ✅ Done |
| 2 | Agents & Tools | [02-agents-and-tools.md](02-agents-and-tools.md) | ✅ Done |
| 3 | Orchestrations (Sequential, Concurrent, Handoff, GroupChat, Magentic) | [03-orchestrations.md](03-orchestrations.md) | ✅ Done |
| 4 | Workflows (graph, functional, control-flow, parallelism) | [04-workflows.md](04-workflows.md) | ✅ Done |
| 5 | Tool approval & Middleware | [05-middleware-and-approval.md](05-middleware-and-approval.md) | ✅ Done |
| 6 | Memory & Context Providers | [06-memory-and-context.md](06-memory-and-context.md) | ✅ Done |
| 7 | MCP (client & server) | [07-mcp.md](07-mcp.md) | ✅ Done |
| 8 | A2A (agent-to-agent) | [08-a2a.md](08-a2a.md) | ✅ Done |
| 9 | Human-in-the-Loop & Checkpointing | [09-hitl-and-checkpointing.md](09-hitl-and-checkpointing.md) | ✅ Done |
| 10 | Observability | [10-observability.md](10-observability.md) | ✅ Done |
| 11 | Evaluation | [11-evaluation.md](11-evaluation.md) | ✅ Done |
| 12 | Declarative YAML workflows | [12-declarative.md](12-declarative.md) | ✅ Done (documented) |
| 13 | DevUI | [13-devui.md](13-devui.md) | ✅ Done |
| 14 | Hosting (Azure Functions, Durable Task, A2A) | [14-hosting.md](14-hosting.md) | ✅ Done |

## Package layout

| Package | Provides |
|---------|----------|
| `agent-framework-core` | `Agent`, `tool`, `AgentSession`, `WorkflowBuilder`, middleware, context providers |
| `agent-framework-foundry` | `FoundryChatClient`, `FoundryAgent`, `FoundryEvals` |
| `agent-framework-orchestrations` | `SequentialBuilder`, `ConcurrentBuilder`, `HandoffBuilder`, `GroupChatBuilder`, `MagenticBuilder` |
| `agent-framework-a2a` | `A2AAgent` (client), `A2AExecutor` (server) |
| `agent-framework-azure-cosmos` | `CosmosCheckpointStorage`, `CosmosHistoryProvider` |
| `agent-framework-devui` | local developer UI |

## Reference

- Framework docs: https://learn.microsoft.com/agent-framework/
- Python samples: https://github.com/microsoft/agent-framework/tree/main/python/samples

## Live wiring (feature flags)

Several capabilities are wired into the running fleet behind config toggles
([config.py](../../backend/src/config.py)), all **off by default**:

| Flag | Effect |
|------|--------|
| `ENABLE_OBSERVABILITY` | Turn on OpenTelemetry instrumentation at startup |
| `ENABLE_MCP_THREAT_INTEL` + `MCP_THREAT_INTEL_URL` | Add a remote threat-intel MCP server as a ThreatIntelAgent tool |
| `ENABLE_REMOTE_SOC_A2A` + `REMOTE_SOC_A2A_URL` | Expose a remote partner-SOC agent (A2A) as an orchestrator delegation tool |
| `ENABLE_APPROVAL_REMEDIATION` | Give the RemediationAgent approval-gated write tools (else read-only) |

When an approval-gated tool is invoked, the stream emits an `approval_required`
SSE event, which the frontend renders as a distinct step in the workflow trace.
