// src/components/layout/LeftSidebar.tsx

import { DateSearch } from "../sidebar/DateSearch";
import { AIThreatHunt } from "../sidebar/AIThreatHunt";
import { TargetedInvestigation } from "../sidebar/TargetedInvestigation";
import { WorkflowTrace } from "../sidebar/WorkflowTrace";
import type { TraceStep } from "../../types/events";

interface Props {
  workflowTrace: TraceStep[];
  onSendMessage: (msg: string) => void;
  onClear: () => void;
  isStreaming: boolean;
}

export function LeftSidebar({ workflowTrace, onSendMessage, onClear, isStreaming }: Props) {
  return (
    <aside className="w-[280px] border-r border-gray-200 flex flex-col bg-white overflow-hidden">
      <div className="p-4 space-y-5 overflow-y-auto flex-1">
        <DateSearch onSearch={onSendMessage} disabled={isStreaming} />
        <AIThreatHunt onSearch={onSendMessage} disabled={isStreaming} />
        <TargetedInvestigation onSearch={onSendMessage} disabled={isStreaming} />
      </div>
      <div className="border-t border-gray-200 p-4 flex-none">
        <WorkflowTrace steps={workflowTrace} />
      </div>
      <div className="p-3 border-t border-gray-200">
        <button
          onClick={onClear}
          className="w-full py-2 bg-red-600 text-white text-sm rounded hover:bg-red-700 transition-colors focus:outline-none focus:ring-2 focus:ring-red-500"
        >
          🗑 Clear Chat &amp; Memory
        </button>
      </div>
    </aside>
  );
}
