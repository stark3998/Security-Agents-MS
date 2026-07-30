// src/types/events.ts

export type SSEEventType =
  | "agent_transfer"
  | "tool_call"
  | "tool_result"
  | "agent_message"
  | "approval_required"
  | "done";

export interface AgentTransferPayload {
  from: string;
  to: string;
}

export interface ToolCallPayload {
  tool: string;
  args: Record<string, unknown>;
}

export interface ToolResultPayload {
  tool: string;
  result_summary: string;
}

export interface ApprovalRequiredPayload {
  tool: string;
  args: Record<string, unknown>;
}

export interface AgentMessagePayload {
  text: string;
}

export interface DonePayload {
  response: string;
}

export interface TraceStep {
  id: string;
  type: SSEEventType;
  label: string;
  status: "running" | "done";
  timestamp: number;
}

export interface Message {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: number;
}

export interface TrackedItem {
  id: string;
  type: "Alert" | "Case" | "IP" | "Model" | "Agent" | "Prompt-Hash" | "Session" | "User";
  value: string;
}
