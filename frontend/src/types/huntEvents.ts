// src/types/huntEvents.ts

export type HuntVerdict = "confirmed" | "denied" | "partial" | "insufficient" | "open";

export type HuntEvent =
  | { type: "hunt_start"; session_id: string; objective: string; timestamp: string }
  | {
      type: "hypothesis_generated";
      iteration: number;
      hypothesis: string;
      signals_to_query: string[];
      rationale: string;
    }
  | { type: "tool_called"; iteration: number; tool: string }
  | {
      type: "tool_result";
      iteration: number;
      tool: string;
      finding_count: number;
      severity: string | null;
      summary: string;
    }
  | {
      type: "hypothesis_evaluated";
      iteration: number;
      verdict: HuntVerdict;
      confidence: string;
      pivot_to: string | null;
      summary: string;
    }
  | { type: "ioc_discovered"; iteration: number; ioc_type: string; value: string; context: string }
  | {
      type: "hunt_concluded";
      total_iterations: number;
      findings_count: number;
      ioc_count: number;
      report_markdown: string;
    }
  | { type: "tool_error"; iteration: number; tool: string; message: string }
  | { type: "error"; message: string };
