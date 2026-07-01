// src/components/layout/LeftSidebar.tsx

import { useState } from "react";
import { AnimatePresence, m } from "motion/react";
import { DateSearch } from "../sidebar/DateSearch";
import { AIThreatHunt } from "../sidebar/AIThreatHunt";
import { TargetedInvestigation } from "../sidebar/TargetedInvestigation";
import { WorkflowTrace } from "../sidebar/WorkflowTrace";
import { TrashIcon } from "../ui/icons";
import type { TraceStep } from "../../types/events";

interface Props {
  workflowTrace: TraceStep[];
  onSendMessage: (msg: string) => void;
  onClear: () => void;
  isStreaming: boolean;
  /** True when no project is selected — blocks the hunt actions. */
  noProject?: boolean;
}

export function LeftSidebar({
  workflowTrace,
  onSendMessage,
  onClear,
  isStreaming,
  noProject = false,
}: Props) {
  const [confirming, setConfirming] = useState(false);

  // Hunt actions require a selected project (and no in-flight stream).
  const huntsDisabled = isStreaming || noProject;

  const handleClear = () => {
    onClear();
    setConfirming(false);
  };

  return (
    <aside className="flex w-[280px] flex-none flex-col overflow-hidden border-r border-border bg-canvas">
      <div className="flex-1 space-y-3 overflow-y-auto p-3">
        <DateSearch onSearch={onSendMessage} disabled={huntsDisabled} />
        <AIThreatHunt onSearch={onSendMessage} disabled={huntsDisabled} />
        <TargetedInvestigation onSearch={onSendMessage} disabled={huntsDisabled} />
        <WorkflowTrace steps={workflowTrace} />
      </div>
      <div className="flex-none border-t border-border p-3">
        <AnimatePresence mode="wait" initial={false}>
          {confirming ? (
            <m.div
              key="confirm"
              initial={{ opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 4 }}
              transition={{ duration: 0.15 }}
              className="flex items-center gap-2"
            >
              <span className="flex-1 text-xs font-medium text-fg" role="status">
                Clear all chat &amp; memory?
              </span>
              <button
                type="button"
                onClick={() => setConfirming(false)}
                className="rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-xs font-medium text-fg transition-colors hover:bg-surface focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleClear}
                autoFocus
                className="rounded-lg border border-severity-critical/40 bg-severity-critical/15 px-2.5 py-1.5 text-xs font-semibold text-severity-critical transition-colors hover:bg-severity-critical/25 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
              >
                Clear
              </button>
            </m.div>
          ) : (
            <m.button
              key="trigger"
              onClick={() => setConfirming(true)}
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.15 }}
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.98 }}
              className="flex w-full items-center justify-center gap-2 rounded-lg border border-severity-critical/25 bg-severity-critical/5 py-2 text-sm font-medium text-severity-critical transition-colors hover:bg-severity-critical/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical"
            >
              <TrashIcon width={15} height={15} />
              Clear Chat &amp; Memory
            </m.button>
          )}
        </AnimatePresence>
      </div>
    </aside>
  );
}
