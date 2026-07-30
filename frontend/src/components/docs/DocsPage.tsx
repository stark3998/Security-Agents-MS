// src/components/docs/DocsPage.tsx
// Dedicated, searchable in-app documentation with animated data-flow diagrams.
// Left rail = search + table of contents (scroll-spy highlighted); right =
// scrollable content. All content is derived from docsData so search stays in sync.

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { m } from "motion/react";
import { FlowDiagram } from "./FlowDiagram";
import {
  AGENTS,
  CAPABILITIES,
  DATA_SOURCES,
  DETECTIONS,
  SSE_EVENTS,
  agentFlow,
  architectureEdges,
  architectureNodes,
  lifecycleEdges,
  lifecycleNodes,
  type AgentDoc,
  type Capability,
} from "./docsData";
import {
  ActivityIcon,
  BoltIcon,
  BookIcon,
  BrainIcon,
  DatabaseIcon,
  LinkIcon,
  SearchIcon,
  ShieldIcon,
  TargetIcon,
  UsersIcon,
  type IconProps,
} from "../ui/icons";

interface DocSection {
  id: string;
  title: string;
  icon: (p: IconProps) => ReactNode;
  indent?: boolean;
  search: string;
  render: () => ReactNode;
}

// --------------------------------------------------------------------------- small building blocks

function Lead({ children }: { children: ReactNode }) {
  return <p className="mb-3 max-w-3xl text-sm leading-relaxed text-fg">{children}</p>;
}

function P({ children }: { children: ReactNode }) {
  return <p className="mb-3 max-w-3xl text-sm leading-relaxed text-muted">{children}</p>;
}

function H({ icon: Icon, children }: { icon: (p: IconProps) => ReactNode; children: ReactNode }) {
  return (
    <div className="mb-3 flex items-center gap-2.5">
      <span className="grid h-8 w-8 flex-none place-items-center rounded-lg bg-primary/12 text-primary ring-1 ring-primary/25">
        <Icon width={17} height={17} />
      </span>
      <h2 className="text-lg font-semibold tracking-tight text-fg">{children}</h2>
    </div>
  );
}

function Chip({ children, tone = "muted" }: { children: ReactNode; tone?: "muted" | "primary" }) {
  const cls =
    tone === "primary"
      ? "border-primary/30 bg-primary/10 text-primary-chip"
      : "border-border bg-surface-2 text-muted";
  return (
    <span className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[11px] ${cls}`}>
      {children}
    </span>
  );
}

function Steps({ items }: { items: string[] }) {
  return (
    <ol className="mb-3 space-y-1.5">
      {items.map((s, i) => (
        <li key={i} className="flex gap-2.5 text-sm text-muted">
          <span className="grid h-5 w-5 flex-none place-items-center rounded-full bg-surface-2 text-[11px] font-semibold text-fg">
            {i + 1}
          </span>
          <span className="leading-relaxed">{s}</span>
        </li>
      ))}
    </ol>
  );
}

function RefTable({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <div className="my-3 overflow-x-auto rounded-xl border border-border">
      <table className="w-full border-collapse text-left text-xs">
        <thead>
          <tr className="bg-surface-2">
            {head.map((h) => (
              <th key={h} className="px-3 py-2 font-semibold text-fg">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-t border-border">
              {r.map((c, j) => (
                <td key={j} className="px-3 py-2 align-top text-muted">
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AgentCard({ agent }: { agent: AgentDoc }) {
  const { nodes, edges } = agentFlow(agent);
  return (
    <div className="rounded-2xl border border-border bg-surface p-4 shadow-sm">
      <H icon={BrainIcon}>{agent.name}</H>
      <Lead>{agent.purpose}</Lead>
      <FlowDiagram
        nodes={nodes}
        edges={edges}
        height={160}
        caption={`Input: ${agent.input}  →  Output: ${agent.output}`}
      />
      <div className="mb-3 flex flex-wrap gap-1.5">
        {agent.tools.map((t) => (
          <Chip key={t}>{t}</Chip>
        ))}
      </div>
      <Steps items={agent.steps} />
    </div>
  );
}

function CapabilityCard({ capability: c }: { capability: Capability }) {
  return (
    <div className="rounded-2xl border border-border bg-surface p-4 shadow-sm">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-fg">{c.name}</h3>
        <Chip tone="primary">{c.api}</Chip>
      </div>
      <p className="mb-3 text-sm leading-relaxed text-fg">{c.what}</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-border bg-surface-2/50 p-3">
          <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-primary-chip">
            How it works
          </p>
          <p className="text-xs leading-relaxed text-muted">{c.how}</p>
        </div>
        <div className="rounded-xl border border-border bg-surface-2/50 p-3">
          <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-accent">
            In this fleet
          </p>
          <p className="text-xs leading-relaxed text-muted">{c.example}</p>
        </div>
      </div>
    </div>
  );
}

// --------------------------------------------------------------------------- sections

const SECTIONS: DocSection[] = [
  {
    id: "overview",
    title: "Overview",
    icon: BookIcon,
    search: "overview what is secops fleet multi-agent soc security operations microsoft agent framework",
    render: () => (
      <>
        <H icon={BookIcon}>What is the SecOps Fleet?</H>
        <Lead>
          The SecOps Fleet is a multi-agent security-operations assistant. You ask a question in plain
          English ("pull alerts for the last 24 hours", "hunt AI threats", "correlate all signals") and a
          fleet of specialist AI agents investigates across your Entra ID, Log Analytics, Sentinel, and
          Defender data, then returns one synthesised report.
        </Lead>
        <P>
          It runs on the <strong className="text-fg">Microsoft Agent Framework</strong>. A single
          Orchestrator agent routes each request to the right specialists — or fans them out through a
          built-in orchestration — while streaming every step back to this UI in real time. Every
          remediation action is advisory and marked "requires human approval": the fleet reads, it does
          not act on its own.
        </P>
        <P>
          Use the left sidebar to launch date-scoped searches, AI threat hunts, and targeted
          investigations; watch the live workflow trace as agents hand off and call tools; and pin
          artifacts (alerts, cases, IPs) to the tracker to hunt them later. This page explains exactly
          what happens under the hood — search it any time with the box on the left.
        </P>
      </>
    ),
  },
  {
    id: "architecture",
    title: "Architecture",
    icon: ActivityIcon,
    search: "architecture system diagram browser fastapi orchestrator specialists azure data flow",
    render: () => (
      <>
        <H icon={ActivityIcon}>System Architecture</H>
        <Lead>
          The browser talks to a FastAPI backend, which validates your Entra ID token, resolves the active
          project's data connections, and runs the Orchestrator agent. The Orchestrator delegates to
          specialists that query your Azure security data and stream results back.
        </Lead>
        <FlowDiagram
          nodes={architectureNodes}
          edges={architectureEdges}
          height={330}
          originX={90}
          originY={44}
          colGap={210}
          rowGap={56}
          caption="Browser → FastAPI (auth + SSE) → Orchestrator → specialist agents. Specialists query Azure data (Microsoft Graph, Log Analytics KQL, Sentinel, Defender XDR) and return tagged findings."
        />
        <P>
          Agents are created client-side from a single Foundry chat client at startup — there are no
          server-managed agent resources or threads. In LOCAL_MODE the backend needs no Azure and replays
          a scripted demo stream so the whole UI works offline.
        </P>
      </>
    ),
  },
  {
    id: "lifecycle",
    title: "End-to-End Request Flow",
    icon: BoltIcon,
    search: "lifecycle request flow end to end jwt validate project bundle run stream sse events ui render main application",
    render: () => (
      <>
        <H icon={BoltIcon}>End-to-End Request Flow</H>
        <Lead>
          This is exactly what happens, in order, from pressing Enter to seeing the report — the main
          application flow.
        </Lead>
        <FlowDiagram
          nodes={lifecycleNodes}
          edges={lifecycleEdges}
          height={240}
          caption="One POST /api/chat request: authenticate → resolve data → stream the agent run → translate framework events → render."
        />
        <Steps
          items={[
            "The browser sends your message to POST /api/chat with your MSAL bearer token.",
            "FastAPI validates the Entra ID JWT (RS256 + JWKS, v1/v2 issuer) and derives your user context.",
            "The backend resolves the selected project and builds its per-project data-client bundle.",
            "It runs the Orchestrator agent with stream = True — an async run, no threads.",
            "The event bridge translates each framework Content item into an SSE event.",
            "Events stream to the browser: agent_transfer, tool_call, tool_result, approval_required, agent_message, then done.",
            "The UI renders transfers and tool calls in the workflow trace and types out the report; the done event carries the full Markdown.",
          ]}
        />
      </>
    ),
  },
  {
    id: "events",
    title: "Streaming Events",
    icon: LinkIcon,
    search: "sse events streaming agent_transfer tool_call tool_result approval_required agent_message done payload",
    render: () => (
      <>
        <H icon={LinkIcon}>Streaming Events (SSE)</H>
        <Lead>
          The run streams as Server-Sent Events. The workflow trace on the left is built from these; the
          chat bubble is built from the text ones.
        </Lead>
        <RefTable
          head={["Event", "Payload", "Meaning"]}
          rows={SSE_EVENTS.map((e) => [<Chip key={e.type}>{e.type}</Chip>, <Chip key="p">{e.payload}</Chip>, e.meaning])}
        />
      </>
    ),
  },
  {
    id: "fleet",
    title: "The Agent Fleet",
    icon: UsersIcon,
    search: "agent fleet specialists orchestrator triage ai runtime correlation threat intel remediation quality manager",
    render: () => (
      <>
        <H icon={UsersIcon}>The Agent Fleet</H>
        <Lead>
          Eight agents make up the fleet. The Orchestrator is the entry point; six specialists do the
          investigation work; a neutral Manager moderates the group-chat and Magentic orchestrations.
          Each agent below shows its exact input → tools → output flow.
        </Lead>
        <div className="flex flex-wrap gap-1.5">
          {AGENTS.map((a) => (
            <Chip key={a.id} tone="primary">
              {a.name}
            </Chip>
          ))}
        </div>
      </>
    ),
  },
  ...AGENTS.map<DocSection>((agent) => ({
    id: agent.id,
    title: agent.name.replace("Agent", ""),
    icon: BrainIcon,
    indent: true,
    search: `${agent.name} ${agent.purpose} ${agent.tools.join(" ")} ${agent.steps.join(" ")} ${agent.tags ?? ""}`.toLowerCase(),
    render: () => <AgentCard agent={agent} />,
  })),
  {
    id: "capabilities",
    title: "Framework Capabilities",
    icon: TargetIcon,
    search:
      "agent framework capabilities orchestrations workflows mcp a2a middleware memory hitl checkpointing observability evaluation devui hosting tools",
    render: () => (
      <>
        <H icon={TargetIcon}>Agent Framework Capabilities</H>
        <Lead>
          The fleet is a working showcase of the Microsoft Agent Framework. Every agent is created
          client-side from a single <Chip tone="primary">FoundryChatClient</Chip>, so there is one model
          connection and one place to reason about cost and auth.
        </Lead>
        <P>
          The mental model is a short pipeline: a Foundry model becomes an <em>agent</em> when you attach a
          system prompt and tools; the orchestrator turns each specialist into a <em>tool</em> it can call;
          and richer coordination is expressed either as a packaged <em>orchestration</em> or a hand-wired{" "}
          <em>workflow graph</em>. Everything else below (middleware, memory, MCP, A2A, HITL, observability,
          evaluation, hosting) layers onto that same pipeline.
        </P>
        <Steps
          items={[
            "client.as_agent(instructions, tools) → a specialist agent (Triage, AIRuntime, Correlation, …).",
            "specialist.as_tool(name) → the orchestrator delegates by calling the specialist like a function.",
            "Orchestrations / workflows → fan out, chain, hand off, debate, or route across specialists.",
            "Middleware, memory, observability & approvals wrap every run and tool call.",
          ]}
        />
        <div className="mt-4 grid gap-3">
          {CAPABILITIES.map((c) => (
            <CapabilityCard key={c.name} capability={c} />
          ))}
        </div>
      </>
    ),
  },
  {
    id: "data",
    title: "Data Sources",
    icon: DatabaseIcon,
    search: "data sources entra id microsoft graph log analytics kql sentinel defender xdr app insights apim",
    render: () => (
      <>
        <H icon={DatabaseIcon}>Data Sources</H>
        <Lead>
          Every finding is grounded in your own Azure security telemetry — the fleet only reads. Each
          project configures its own connections; the shared fleet queries whichever project you select.
        </Lead>
        <RefTable
          head={["Source", "Accessed via", "Used by"]}
          rows={DATA_SOURCES.map((d) => [<strong key={d.name} className="text-fg">{d.name}</strong>, d.via, d.used])}
        />
      </>
    ),
  },
  {
    id: "detections",
    title: "Detection Catalog",
    icon: ShieldIcon,
    search:
      "detections catalog aitd prompt injection content safety cost abuse malicious model compromised account threat intel mitre atlas owasp llm",
    render: () => (
      <>
        <H icon={ShieldIcon}>AI-Threat Detection Catalog</H>
        <Lead>
          The AIRuntime and Correlation agents run nine deterministic rules (AITD-001…009). Each fuses
          multiple signals and carries MITRE ATLAS and OWASP LLM tags that flow through to the report
          verbatim.
        </Lead>
        <RefTable
          head={["Rule", "Title", "Agent", "MITRE ATLAS", "OWASP LLM"]}
          rows={DETECTIONS.map((d) => [
            <Chip key={d.id}>{d.id}</Chip>,
            <strong key="t" className="text-fg">{d.title}</strong>,
            d.agent,
            d.atlas,
            d.owasp,
          ])}
        />
      </>
    ),
  },
];

// --------------------------------------------------------------------------- page

export function DocsPage() {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState<string>(SECTIONS[0].id);
  const scrollRef = useRef<HTMLDivElement>(null);

  const q = query.trim().toLowerCase();
  const filtered = useMemo(
    () => (q ? SECTIONS.filter((s) => s.title.toLowerCase().includes(q) || s.search.includes(q)) : SECTIONS),
    [q],
  );

  // Scroll-spy: highlight the top-most visible section in the TOC.
  useEffect(() => {
    const root = scrollRef.current;
    if (!root) return;
    const obs = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]) setActive(visible[0].target.id);
      },
      { root, rootMargin: "0px 0px -72% 0px", threshold: 0 },
    );
    root.querySelectorAll("[data-doc-section]").forEach((el) => obs.observe(el));
    return () => obs.disconnect();
  }, [filtered]);

  // Deep link: on mount, scroll to ?doc=<sectionId> if present and valid.
  useEffect(() => {
    const target = new URLSearchParams(window.location.search).get("doc");
    if (target && SECTIONS.some((s) => s.id === target)) {
      setActive(target);
      requestAnimationFrame(() =>
        document.getElementById(target)?.scrollIntoView({ block: "start" }),
      );
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const goto = (id: string) => {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
    const url = `${window.location.pathname}?doc=${encodeURIComponent(id)}`;
    window.history.replaceState(null, "", url);
  };

  return (
    <div className="flex h-full min-h-0 w-full">
      {/* TOC + search */}
      <nav className="flex w-72 flex-none flex-col border-r border-border bg-surface/50">
        <div className="border-b border-border p-3">
          <div className="relative">
            <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted">
              <SearchIcon width={15} height={15} />
            </span>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search the docs…"
              className="w-full rounded-lg border border-border bg-surface-2 py-2 pl-8 pr-3 text-sm text-fg placeholder:text-muted focus:border-primary/50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary/40"
            />
          </div>
        </div>
        <ol className="flex-1 overflow-y-auto p-2">
          {filtered.map((s) => {
            const Icon = s.icon;
            const isActive = active === s.id;
            return (
              <li key={s.id}>
                <button
                  type="button"
                  onClick={() => goto(s.id)}
                  className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-sm transition-colors ${
                    s.indent ? "pl-7" : ""
                  } ${
                    isActive
                      ? "bg-primary/12 font-medium text-primary-chip"
                      : "text-muted hover:bg-surface-2 hover:text-fg"
                  }`}
                >
                  {!s.indent && <Icon width={15} height={15} />}
                  <span className="truncate">{s.title}</span>
                </button>
              </li>
            );
          })}
          {filtered.length === 0 && (
            <li className="px-3 py-6 text-center text-sm text-muted">No sections match "{query}".</li>
          )}
        </ol>
      </nav>

      {/* Content */}
      <div ref={scrollRef} className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-4xl px-6 py-8">
          <m.div
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.25 }}
            className="mb-6"
          >
            <p className="text-xs font-semibold uppercase tracking-wider text-primary-chip">Documentation</p>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-fg">SecOps Fleet — How it works</h1>
            <p className="mt-1 text-sm text-muted">
              Architecture, the end-to-end request flow, and every agent — with live data-flow diagrams.
            </p>
          </m.div>

          {filtered.map((s) => (
            <section key={s.id} id={s.id} data-doc-section className="scroll-mt-6 py-6">
              {s.render()}
            </section>
          ))}

          {filtered.length === 0 && (
            <div className="py-16 text-center text-muted">
              No documentation matches "<span className="text-fg">{query}</span>".
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
