// src/components/sidebar/WorkflowTrace.tsx

import { memo, type ReactNode } from "react";
import { AnimatePresence, m } from "motion/react";
import type { TraceStep, SSEEventType } from "../../types/events";
import { SectionCard } from "../ui/SectionCard";
import {
  ArrowRightLeftIcon,
  BoltIcon,
  CheckIcon,
  ArrowRightIcon,
  ShieldIcon,
} from "../ui/icons";

interface Props {
  steps: TraceStep[];
}

// Icon per event type (semantics preserved from the original typeIcons map).
const stepIcon: Record<SSEEventType, ReactNode> = {
  agent_transfer: <ArrowRightLeftIcon width={13} height={13} />,
  tool_call: <BoltIcon width={13} height={13} />,
  tool_result: <CheckIcon width={13} height={13} />,
  agent_message: <ArrowRightIcon width={13} height={13} />,
  approval_required: <ShieldIcon width={13} height={13} />,
  done: <CheckIcon width={13} height={13} />,
};

// Token color per event type for the step circle.
const stepTone: Record<SSEEventType, string> = {
  agent_transfer: "text-accent ring-accent/30 bg-accent/10",
  tool_call: "text-primary-chip ring-primary/30 bg-primary/10",
  tool_result: "text-severity-low ring-severity-low/30 bg-severity-low/10",
  agent_message: "text-muted ring-border bg-surface-2",
  approval_required: "text-severity-high ring-severity-high/30 bg-severity-high/10",
  done: "text-severity-low ring-severity-low/30 bg-severity-low/10",
};

function TraceStepRow({ step, isLast }: { step: TraceStep; isLast: boolean }) {
  const running = step.status === "running";
  const tone = stepTone[step.type] ?? stepTone.agent_message;
  // Strip the leading emoji prefix the hook adds to tool labels; the icon conveys it.
  const label = step.label.replace(/^[⚡✓]\s*/, "");

  return (
    <m.li
      layout
      initial={{ opacity: 0, x: -8 }}
      animate={{ opacity: 1, x: 0 }}
      exit={{ opacity: 0, x: -8 }}
      transition={{ type: "spring", stiffness: 500, damping: 32, mass: 0.5 }}
      className="relative flex gap-2.5 pb-2.5 last:pb-0"
    >
      {/* Connecting line */}
      {!isLast && (
        <span
          aria-hidden="true"
          className="absolute left-[11px] top-6 h-[calc(100%-1.25rem)] w-px bg-border"
        />
      )}
      {/* Step circle */}
      <span
        className={`relative z-10 grid h-[22px] w-[22px] flex-none place-items-center rounded-full ring-1 ${tone}`}
      >
        {running && step.type === "tool_call" ? (
          <m.span
            key="pulse"
            initial={{ scale: 0.6, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
          >
            {stepIcon[step.type]}
          </m.span>
        ) : step.status === "done" ? (
          <m.span
            key="pop"
            initial={{ scale: 0.4 }}
            animate={{ scale: 1 }}
            transition={{ type: "spring", stiffness: 600, damping: 18 }}
          >
            {stepIcon[step.type]}
          </m.span>
        ) : (
          stepIcon[step.type]
        )}
      </span>

      {/* Label */}
      <div className="min-w-0 flex-1 pt-0.5">
        <div
          className={`relative overflow-hidden truncate rounded-md px-1.5 py-0.5 font-mono text-[11px] ${
            running
              ? "bg-primary/5 text-fg"
              : step.type === "agent_transfer"
                ? "text-accent"
                : "text-muted"
          }`}
          title={label}
        >
          {label}
          {/* Status is otherwise conveyed only by icon+color — expose it to screen readers. */}
          <span className="sr-only">{running ? " — running" : " — done"}</span>
          {running && (
            <span
              aria-hidden="true"
              className="absolute inset-0 -translate-x-full animate-shimmer bg-[linear-gradient(90deg,transparent,rgb(var(--c-primary)/0.18),transparent)] bg-[length:200%_100%]"
            />
          )}
        </div>
      </div>
    </m.li>
  );
}

function WorkflowTraceImpl({ steps }: Props) {
  return (
    <SectionCard
      icon={<BoltIcon width={14} height={14} />}
      title="Agent Workflow Trace"
      subtitle="Live execution path"
    >
      {steps.length === 0 ? (
        <p className="py-2 text-center text-[11px] italic text-muted">No activity yet</p>
      ) : (
        <ol
          className="max-h-56 overflow-y-auto pr-1"
          aria-live="polite"
          aria-label="Agent workflow steps"
        >
          <AnimatePresence initial={false}>
            {steps.map((step, i) => (
              <TraceStepRow key={step.id} step={step} isLast={i === steps.length - 1} />
            ))}
          </AnimatePresence>
        </ol>
      )}
    </SectionCard>
  );
}

/** Memoized so streamed chat tokens don't re-render the trace. */
export const WorkflowTrace = memo(WorkflowTraceImpl);
