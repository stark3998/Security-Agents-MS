// src/components/ThreatHuntPanel.tsx

import { useState, useRef, useEffect, useCallback } from "react";
import { m } from "motion/react";
import { SectionCard } from "./ui/SectionCard";
import { Markdown } from "./chat/Markdown";
import {
  TargetIcon,
  ChevronDownIcon,
  AlertIcon,
  RetryIcon,
  ShieldIcon,
  BoltIcon,
} from "./ui/icons";
import { authHeaders } from "../api/token";
import { useErrorToast } from "../context/ErrorContext";
import type { HuntEvent, HuntVerdict } from "../types/huntEvents";

// ── SSE parse ─────────────────────────────────────────────────────────────────

/**
 * Parses raw SSE stream text into HuntEvent objects.
 * Handles partial chunks — only lines starting with "data: " are processed.
 * Exported so the pure parse logic can be unit-tested without rendering the component.
 */
export function parseHuntSSEChunk(chunk: string): HuntEvent[] {
  const events: HuntEvent[] = [];
  const lines = chunk.split("\n");
  for (const line of lines) {
    if (!line.startsWith("data: ")) continue;
    const raw = line.slice(6).trim();
    if (!raw) continue;
    try {
      events.push(JSON.parse(raw) as HuntEvent);
    } catch {
      // malformed line — skip silently
    }
  }
  return events;
}

// ── Internal state types ──────────────────────────────────────────────────────

interface ToolEntry {
  tool: string;
  finding_count: number | undefined;
  severity: string | null | undefined;
  summary: string | undefined;
  hasResult: boolean;
  hasError?: boolean;
  errorMessage?: string;
}

interface IterationState {
  number: number;
  hypothesis: string;
  rationale: string;
  signals_to_query: string[];
  toolCalls: ToolEntry[];
  verdict: {
    verdict: HuntVerdict;
    confidence: string;
    pivot_to: string | null;
    summary: string;
  } | null;
}

interface IocItem {
  ioc_type: string;
  value: string;
  context: string;
}

interface ConclusionState {
  total_iterations: number;
  findings_count: number;
  ioc_count: number;
  report_markdown: string;
}

type HuntStatus = "idle" | "hunting" | "complete" | "error";

// ── Badge class helpers ───────────────────────────────────────────────────────

function verdictClasses(verdict: HuntVerdict): string {
  switch (verdict) {
    case "confirmed":
      return "bg-severity-low/15 text-severity-low border-severity-low/30";
    case "denied":
      return "bg-severity-critical/15 text-severity-critical border-severity-critical/30";
    case "partial":
    case "insufficient":
      return "bg-severity-medium/15 text-severity-medium border-severity-medium/30";
    case "open":
      return "bg-surface-2 text-muted border-border";
  }
}

function severityClasses(severity: string | null | undefined): string {
  if (!severity) return "bg-surface-2 text-muted border-border";
  switch (severity.toLowerCase()) {
    case "critical":
      return "bg-severity-critical/15 text-severity-critical border-severity-critical/30";
    case "high":
      return "bg-severity-high/15 text-severity-high border-severity-high/30";
    case "medium":
      return "bg-severity-medium/15 text-severity-medium border-severity-medium/30";
    case "low":
      return "bg-severity-low/15 text-severity-low border-severity-low/30";
    default:
      return "bg-surface-2 text-muted border-border";
  }
}

function findingChipClasses(count: number): string {
  if (count === 0) return "bg-severity-low/15 text-severity-low border-severity-low/30";
  if (count <= 2) return "bg-severity-medium/15 text-severity-medium border-severity-medium/30";
  return "bg-severity-critical/15 text-severity-critical border-severity-critical/30";
}

// ── Sub-components ────────────────────────────────────────────────────────────

function StatusBadge({ status }: { status: HuntStatus }) {
  if (status === "hunting") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-1 text-xs font-medium text-primary-chip">
        <span className="relative flex h-2 w-2" aria-hidden="true">
          <m.span
            className="absolute inline-flex h-full w-full rounded-full bg-primary"
            animate={{ opacity: [0.6, 0, 0.6], scale: [1, 2.2, 1] }}
            transition={{ duration: 1.8, repeat: Infinity, ease: "easeOut" }}
          />
          <span className="relative inline-flex h-2 w-2 rounded-full bg-primary" />
        </span>
        Hunting…
      </span>
    );
  }
  if (status === "complete") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-severity-low/30 bg-severity-low/10 px-2.5 py-1 text-xs font-medium text-severity-low">
        Complete
      </span>
    );
  }
  if (status === "error") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-severity-critical/30 bg-severity-critical/10 px-2.5 py-1 text-xs font-medium text-severity-critical">
        Error
      </span>
    );
  }
  // idle
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-surface-2 px-2.5 py-1 text-xs font-medium text-muted">
      Idle
    </span>
  );
}

function IterationCard({
  iteration,
  isActive,
}: {
  iteration: IterationState;
  isActive: boolean;
}) {
  const [hypothesisExpanded, setHypothesisExpanded] = useState(false);
  const [rationaleOpen, setRationaleOpen] = useState(false);

  const hypothesisLong = iteration.hypothesis.length > 80;

  return (
    <div
      className={`relative overflow-hidden rounded-xl border bg-surface shadow-sm transition-colors ${
        isActive ? "border-primary/40" : "border-border"
      }`}
    >
      {/* Active left-border pulse */}
      {isActive && (
        <div
          className="absolute inset-y-0 left-0 w-0.5 animate-pulse bg-primary"
          aria-hidden="true"
        />
      )}

      <div className="p-4">
        {/* Header: iteration badge + hypothesis */}
        <div className="mb-2 flex items-start gap-2.5">
          <span className="mt-0.5 flex-none rounded-md border border-primary/30 bg-primary/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-primary-chip">
            #{iteration.number}
          </span>
          <div className="min-w-0 flex-1">
            <p
              className={`text-sm font-medium leading-snug text-fg ${
                hypothesisExpanded ? "" : "line-clamp-2"
              }`}
            >
              {iteration.hypothesis}
            </p>
            {hypothesisLong && (
              <button
                type="button"
                onClick={() => setHypothesisExpanded((v) => !v)}
                className="mt-1 text-[11px] text-muted underline-offset-2 hover:text-fg hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                {hypothesisExpanded ? "Show less" : "Show more"}
              </button>
            )}
          </div>
        </div>

        {/* Rationale collapsible */}
        {iteration.rationale && (
          <div className="mb-3">
            <button
              type="button"
              onClick={() => setRationaleOpen((v) => !v)}
              aria-expanded={rationaleOpen}
              className="flex items-center gap-1 text-[11px] font-medium text-muted transition-colors hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <m.span
                animate={{ rotate: rationaleOpen ? 180 : 0 }}
                transition={{ duration: 0.15 }}
                className="flex-none"
              >
                <ChevronDownIcon width={12} height={12} />
              </m.span>
              Rationale
            </button>
            {rationaleOpen && (
              <p className="mt-1.5 rounded-lg border border-border bg-surface-2 p-2.5 text-[12px] leading-relaxed text-muted">
                {iteration.rationale}
              </p>
            )}
          </div>
        )}

        {/* Tool calls */}
        {iteration.toolCalls.length > 0 && (
          <div className="mb-3 space-y-2">
            {iteration.toolCalls.map((tc, i) => (
              <div
                key={`${tc.tool}-${i}`}
                className="flex flex-wrap items-start gap-2 rounded-lg border border-border bg-surface-2 px-3 py-2"
              >
                {/* Tool name */}
                <span className="flex-none rounded-md border border-border bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-fg">
                  {tc.tool}
                </span>

                {tc.hasError ? (
                  <>
                    <span className="flex-none rounded-full border border-severity-critical/30 bg-severity-critical/10 px-2 py-0.5 text-[11px] font-semibold text-severity-critical">
                      Error
                    </span>
                    {tc.errorMessage && (
                      <p className="min-w-0 flex-1 truncate text-[12px] text-severity-critical">
                        {tc.errorMessage}
                      </p>
                    )}
                  </>
                ) : tc.hasResult ? (
                  <>
                    {tc.finding_count !== undefined && (
                      <span
                        className={`flex-none rounded-full border px-2 py-0.5 text-[11px] font-semibold ${findingChipClasses(tc.finding_count)}`}
                      >
                        {tc.finding_count} finding{tc.finding_count !== 1 ? "s" : ""}
                      </span>
                    )}
                    {tc.severity && (
                      <span
                        className={`flex-none rounded-full border px-2 py-0.5 text-[11px] font-semibold capitalize ${severityClasses(tc.severity)}`}
                      >
                        {tc.severity}
                      </span>
                    )}
                    {tc.summary && (
                      <p className="min-w-0 flex-1 truncate text-[12px] text-muted">
                        {tc.summary}
                      </p>
                    )}
                  </>
                ) : (
                  <span className="animate-pulse text-[11px] text-muted">running…</span>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Verdict footer */}
        {iteration.verdict !== null && (
          <div className="mt-1 flex flex-wrap items-center gap-2 border-t border-border pt-3">
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize ${verdictClasses(iteration.verdict.verdict)}`}
            >
              {iteration.verdict.verdict}
            </span>
            <span className="text-[11px] text-muted">
              confidence: {iteration.verdict.confidence}
            </span>
            {iteration.verdict.pivot_to && (
              <span className="text-[11px] text-muted">
                pivot:{" "}
                <span className="font-medium text-fg">{iteration.verdict.pivot_to}</span>
              </span>
            )}
            {iteration.verdict.summary && (
              <p className="w-full text-[12px] leading-relaxed text-muted">
                {iteration.verdict.summary}
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function IOCPanel({ iocs }: { iocs: IocItem[] }) {
  return (
    <SectionCard
      icon={<ShieldIcon width={14} height={14} />}
      title="Indicators of Compromise"
      subtitle={iocs.length > 0 ? `${iocs.length} discovered` : "None yet"}
    >
      {iocs.length === 0 ? (
        <p className="py-2 text-center text-[12px] text-muted">No IOCs captured yet.</p>
      ) : (
        <div className="space-y-2">
          {iocs.map((ioc) => (
            <div
              key={ioc.value}
              className="rounded-lg border border-border bg-surface-2 p-2.5"
            >
              <div className="mb-1 flex items-center gap-2">
                <span className="flex-none rounded border border-border bg-canvas px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide text-muted">
                  {ioc.ioc_type}
                </span>
                <span className="min-w-0 flex-1 truncate font-mono text-[12px] font-medium text-primary">
                  {ioc.value}
                </span>
              </div>
              <p className="text-[11px] leading-relaxed text-muted">{ioc.context}</p>
            </div>
          ))}
        </div>
      )}
    </SectionCard>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

/**
 * ThreatHuntPanel — self-contained hunt UI.
 *
 * Manages its own state. Starts a POST /api/hunt/start SSE stream and renders
 * each hypothesis iteration, tool call, verdict, and IOC in real-time.
 * Cancels the stream on unmount via AbortController.
 */
export function ThreatHuntPanel() {
  const { addError } = useErrorToast();
  const [objective, setObjective] = useState("");
  const [status, setStatus] = useState<HuntStatus>("idle");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [iterations, setIterations] = useState<IterationState[]>([]);
  const [iocs, setIocs] = useState<IocItem[]>([]);
  const [conclusion, setConclusion] = useState<ConclusionState | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const timelineEndRef = useRef<HTMLDivElement>(null);

  // Cancel any in-flight stream on unmount
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  // Auto-scroll timeline bottom when new cards or conclusion appear
  useEffect(() => {
    timelineEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [iterations.length, conclusion]);

  const startHunt = useCallback(async () => {
    const obj = objective.trim();
    if (!obj || status === "hunting") return;

    // Reset all display state for new hunt
    setStatus("hunting");
    setErrorMessage(null);
    setIterations([]);
    setIocs([]);
    setConclusion(null);
    setSessionId(null);

    // Cancel any prior stream
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    // Track whether we received a terminal event so we know how to set final status
    let concludedOrErrored = false;

    // Pure handler — defined here so it closes over only stable state setters
    function handleEvent(event: HuntEvent): void {
      switch (event.type) {
        case "hunt_start":
          setSessionId(event.session_id);
          break;

        case "hypothesis_generated":
          setIterations((prev) => {
            if (prev.some((i) => i.number === event.iteration)) return prev;
            return [
              ...prev,
              {
                number: event.iteration,
                hypothesis: event.hypothesis,
                rationale: event.rationale,
                signals_to_query: event.signals_to_query,
                toolCalls: [],
                verdict: null,
              },
            ];
          });
          break;

        case "tool_called":
          setIterations((prev) =>
            prev.map((iter) => {
              if (iter.number !== event.iteration) return iter;
              return {
                ...iter,
                toolCalls: [
                  ...iter.toolCalls,
                  {
                    tool: event.tool,
                    finding_count: undefined,
                    severity: undefined,
                    summary: undefined,
                    hasResult: false,
                  },
                ],
              };
            })
          );
          break;

        case "tool_result":
          setIterations((prev) =>
            prev.map((iter) => {
              if (iter.number !== event.iteration) return iter;
              const calls = [...iter.toolCalls];
              // Find the last unresolved call for this tool name
              const matches = calls
                .map((tc, idx) => ({ tc, idx }))
                .filter(({ tc }) => tc.tool === event.tool && !tc.hasResult);
              const lastUnresolved = matches.length > 0 ? matches[matches.length - 1] : undefined;
              if (!lastUnresolved) return iter;
              calls[lastUnresolved.idx] = {
                ...calls[lastUnresolved.idx],
                finding_count: event.finding_count,
                severity: event.severity,
                summary: event.summary,
                hasResult: true,
              };
              return { ...iter, toolCalls: calls };
            })
          );
          break;

        case "hypothesis_evaluated":
          setIterations((prev) =>
            prev.map((iter) => {
              if (iter.number !== event.iteration) return iter;
              return {
                ...iter,
                verdict: {
                  verdict: event.verdict,
                  confidence: event.confidence,
                  pivot_to: event.pivot_to,
                  summary: event.summary,
                },
              };
            })
          );
          break;

        case "ioc_discovered":
          setIocs((prev) => {
            if (prev.some((ioc) => ioc.value === event.value)) return prev; // deduplicate by value
            return [
              ...prev,
              { ioc_type: event.ioc_type, value: event.value, context: event.context },
            ];
          });
          break;

        case "hunt_concluded":
          setConclusion({
            total_iterations: event.total_iterations,
            findings_count: event.findings_count,
            ioc_count: event.ioc_count,
            report_markdown: event.report_markdown,
          });
          setStatus("complete");
          concludedOrErrored = true;
          break;

        case "tool_error":
          // Mark the last unresolved call for this tool with an error state.
          setIterations((prev) =>
            prev.map((iter) => {
              if (iter.number !== event.iteration) return iter;
              const calls = [...iter.toolCalls];
              const matches = calls
                .map((tc, idx) => ({ tc, idx }))
                .filter(({ tc }) => tc.tool === event.tool && !tc.hasResult);
              const lastUnresolved =
                matches.length > 0 ? matches[matches.length - 1] : undefined;
              if (!lastUnresolved) return iter;
              calls[lastUnresolved.idx] = {
                ...calls[lastUnresolved.idx],
                hasResult: true,
                hasError: true,
                errorMessage: event.message,
              };
              return { ...iter, toolCalls: calls };
            })
          );
          break;

        case "error":
          setErrorMessage(event.message);
          setStatus("error");
          concludedOrErrored = true;
          break;
      }
    }

    try {
      const headers = await authHeaders();
      const response = await fetch("/api/hunt/start", {
        method: "POST",
        headers,
        body: JSON.stringify({ objective: obj }),
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }
      if (!response.body) {
        throw new Error("No response body from server");
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });

        // Process complete SSE blocks (delimited by \n\n), hold the remainder
        const parts = buffer.split("\n\n");
        buffer = parts.pop() ?? "";

        for (const part of parts) {
          for (const event of parseHuntSSEChunk(part + "\n\n")) {
            handleEvent(event);
          }
        }
      }

      // Flush any remaining buffer after stream ends
      if (buffer.trim()) {
        for (const event of parseHuntSSEChunk(buffer)) {
          handleEvent(event);
        }
      }

      // Stream ended without a terminal event (shouldn't happen in normal flow)
      if (!concludedOrErrored) {
        setStatus("complete");
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return; // intentional unmount cancel
      const message = err instanceof Error ? err.message : "Unknown error";
      setErrorMessage(message);
      setStatus("error");
      // Also push a global toast so the user sees the failure even if they
      // navigate away from the hunt panel mid-stream.
      addError(message, "HuntError");
    }
  }, [objective, status, addError]);

  // Active iteration: the last in the list without a verdict, while hunting
  const openIterations = status === "hunting" ? iterations.filter((i) => i.verdict === null) : [];
  const activeIterationNumber: number | null =
    openIterations.length > 0 ? openIterations[openIterations.length - 1].number : null;

  const isHunting = status === "hunting";

  return (
    <div className="flex h-full overflow-hidden">
      {/* ── Left / main column ── */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Hunt control bar */}
        <div className="flex-none border-b border-border bg-surface p-4">
          <div className="flex items-start gap-3">
            <div className="flex-1">
              <label
                htmlFor="hunt-objective"
                className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-muted"
              >
                Hunt Objective
              </label>
              <input
                id="hunt-objective"
                type="text"
                value={objective}
                onChange={(e) => setObjective(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isHunting) void startHunt();
                }}
                placeholder="e.g. hunt for lateral movement from compromised service principal"
                disabled={isHunting}
                className="w-full rounded-lg border border-border bg-canvas px-3 py-2 text-sm text-fg placeholder:text-muted/60 outline-none transition-colors focus:border-primary/60 focus:ring-2 focus:ring-primary/25 disabled:cursor-not-allowed disabled:opacity-60"
              />
            </div>

            <div className="flex flex-col items-end gap-2 pt-5">
              <m.button
                type="button"
                onClick={() => void startHunt()}
                disabled={isHunting || !objective.trim()}
                whileHover={isHunting || !objective.trim() ? undefined : { y: -1 }}
                whileTap={isHunting || !objective.trim() ? undefined : { scale: 0.97 }}
                className="flex items-center gap-1.5 rounded-lg border border-primary/40 bg-primary/15 px-4 py-2 text-sm font-semibold text-primary-chip transition-colors hover:bg-primary/25 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                <TargetIcon width={14} height={14} />
                Start Hunt
              </m.button>
              <StatusBadge status={status} />
            </div>
          </div>

          {sessionId && (
            <p className="mt-2 text-[11px] text-muted">
              Session:{" "}
              <span className="font-mono text-fg/70">{sessionId}</span>
              <span className="ml-3 font-mono text-primary">
                {iterations.length} iteration{iterations.length !== 1 ? "s" : ""} · {iocs.length} IOC{iocs.length !== 1 ? "s" : ""} · {conclusion ? "report ready" : "no report"}
              </span>
            </p>
          )}
        </div>

        {/* Error banner */}
        {errorMessage && (
          <div className="flex-none border-b border-severity-critical/25 bg-severity-critical/10 px-4 py-3">
            <div className="flex items-center gap-2">
              <AlertIcon
                width={15}
                height={15}
                className="flex-none text-severity-critical"
                aria-hidden="true"
              />
              <p className="flex-1 text-[13px] text-severity-critical">{errorMessage}</p>
              <button
                type="button"
                onClick={() => void startHunt()}
                disabled={!objective.trim()}
                className="flex items-center gap-1 rounded-lg border border-severity-critical/30 bg-severity-critical/10 px-2.5 py-1 text-[12px] font-medium text-severity-critical transition-colors hover:bg-severity-critical/20 disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical"
              >
                <RetryIcon width={12} height={12} />
                Retry
              </button>
            </div>
          </div>
        )}

        {/* Iteration timeline */}
        <div className="flex-1 overflow-y-auto p-4">
          {/* Empty-idle state */}
          {iterations.length === 0 && status === "idle" && (
            <div className="flex h-full flex-col items-center justify-center text-center">
              <div className="mb-3 grid h-12 w-12 place-items-center rounded-xl border border-border bg-surface-2 text-muted">
                <TargetIcon width={22} height={22} />
              </div>
              <p className="text-sm font-medium text-fg">No active hunt</p>
              <p className="mt-1 max-w-xs text-[13px] text-muted">
                Enter an objective above and click &ldquo;Start Hunt&rdquo; to begin.
              </p>
            </div>
          )}

          {/* Waiting for first hypothesis */}
          {iterations.length === 0 && status === "hunting" && (
            <div className="flex flex-col items-center justify-center gap-3 py-12 text-center">
              <div className="grid h-12 w-12 animate-pulse place-items-center rounded-xl border border-primary/30 bg-primary/10 text-primary">
                <BoltIcon width={22} height={22} />
              </div>
              <p className="text-sm font-medium text-fg">Generating first hypothesis…</p>
            </div>
          )}

          {/* Iteration cards */}
          <div className="space-y-4">
            {iterations.map((iter) => (
              <IterationCard
                key={iter.number}
                iteration={iter}
                isActive={iter.number === activeIterationNumber}
              />
            ))}

            {/* Conclusion */}
            {conclusion !== null && (
              <div className="rounded-xl border border-border bg-surface shadow-sm">
                <div className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-3">
                  <ShieldIcon
                    width={15}
                    height={15}
                    className="flex-none text-severity-low"
                    aria-hidden="true"
                  />
                  <h3 className="text-sm font-semibold text-fg">Hunt Conclusion</h3>
                  <div className="ml-auto flex items-center gap-2 text-[11px] text-muted">
                    <span>{conclusion.total_iterations} iterations</span>
                    <span aria-hidden="true">·</span>
                    <span>{conclusion.findings_count} findings</span>
                    <span aria-hidden="true">·</span>
                    <span>{conclusion.ioc_count} IOCs</span>
                  </div>
                </div>
                <div className="p-4 text-sm leading-relaxed text-fg">
                  <Markdown content={conclusion.report_markdown} />
                </div>
              </div>
            )}

            {/* Scroll anchor */}
            <div ref={timelineEndRef} />
          </div>
        </div>
      </div>

      {/* ── Right / IOC sidebar ── */}
      <div className="w-80 flex-none overflow-y-auto border-l border-border bg-canvas p-4">
        <IOCPanel iocs={iocs} />
      </div>
    </div>
  );
}
