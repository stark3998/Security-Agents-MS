// src/components/sidebar/WorkflowTrace.tsx

import type { TraceStep } from "../../types/events";

interface Props {
  steps: TraceStep[];
}

const typeIcons: Record<string, string> = {
  agent_transfer: "→",
  tool_call: "⚡",
  tool_result: "✓",
  agent_message: "💬",
  done: "✅",
};

export function WorkflowTrace({ steps }: Props) {
  return (
    <div>
      <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wide mb-2">
        🤖 Agent Workflow Trace
      </h3>
      <p className="text-xs text-gray-400 mb-2">Live execution path of the last prompt.</p>
      {steps.length === 0 ? (
        <p className="text-xs text-gray-300 italic">No activity yet</p>
      ) : (
        <div className="space-y-1 max-h-48 overflow-y-auto">
          {steps.map((step) => (
            <div
              key={step.id}
              className={`flex items-center gap-1.5 text-xs font-mono ${
                step.status === "running"
                  ? "text-green-600 animate-pulse"
                  : "text-gray-500"
              }`}
            >
              <span className="text-gray-400 flex-shrink-0">
                {typeIcons[step.type] ?? "·"}
              </span>
              <span className="truncate">{step.label}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
