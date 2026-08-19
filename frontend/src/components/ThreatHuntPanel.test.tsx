// src/components/ThreatHuntPanel.test.tsx

import { describe, it, expect } from "vitest";
import { parseHuntSSEChunk } from "./ThreatHuntPanel";

// ── parseHuntSSEChunk ─────────────────────────────────────────────────────────

describe("parseHuntSSEChunk", () => {
  it("parses a single hunt_start event", () => {
    const chunk =
      'data: {"type":"hunt_start","session_id":"s-1","objective":"test","timestamp":"2024-01-01T00:00:00Z"}\n\n';
    const events = parseHuntSSEChunk(chunk);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ type: "hunt_start", session_id: "s-1" });
  });

  it("parses multiple events in one chunk", () => {
    const chunk = [
      'data: {"type":"hunt_start","session_id":"s-1","objective":"o","timestamp":"t"}',
      "",
      'data: {"type":"hypothesis_generated","iteration":1,"hypothesis":"h","signals_to_query":[],"rationale":"r"}',
      "",
    ].join("\n");
    const events = parseHuntSSEChunk(chunk);
    expect(events).toHaveLength(2);
    expect(events[0].type).toBe("hunt_start");
    expect(events[1].type).toBe("hypothesis_generated");
  });

  it("ignores non-data lines (retry, comments, event fields)", () => {
    const chunk = [
      "retry: 1000",
      "comment: keep-alive",
      'data: {"type":"error","message":"oops"}',
      "",
    ].join("\n");
    const events = parseHuntSSEChunk(chunk);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ type: "error", message: "oops" });
  });

  it("silently skips malformed JSON lines", () => {
    const chunk = [
      "data: {not valid json}",
      'data: {"type":"hunt_concluded","total_iterations":3,"findings_count":2,"ioc_count":1,"report_markdown":"# Done"}',
      "",
    ].join("\n");
    const events = parseHuntSSEChunk(chunk);
    expect(events).toHaveLength(1);
    expect(events[0].type).toBe("hunt_concluded");
  });

  it("returns empty array for an empty chunk", () => {
    expect(parseHuntSSEChunk("")).toHaveLength(0);
  });

  it("returns empty array for a keep-alive ping (no data lines)", () => {
    expect(parseHuntSSEChunk(": ping\n\n")).toHaveLength(0);
  });

  it("parses tool_result event with all fields", () => {
    const payload = {
      type: "tool_result",
      iteration: 2,
      tool: "query_sentinel",
      finding_count: 5,
      severity: "High",
      summary: "Found lateral movement",
    };
    const chunk = `data: ${JSON.stringify(payload)}\n\n`;
    const events = parseHuntSSEChunk(chunk);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject(payload);
  });

  it("parses ioc_discovered event", () => {
    const payload = {
      type: "ioc_discovered",
      iteration: 1,
      ioc_type: "IP",
      value: "10.0.0.1",
      context: "Source of brute force",
    };
    const chunk = `data: ${JSON.stringify(payload)}\n\n`;
    const [event] = parseHuntSSEChunk(chunk);
    expect(event).toMatchObject(payload);
  });

  it("strips the 'data: ' prefix correctly including no trailing whitespace issues", () => {
    const chunk = 'data: {"type":"error","message":"trailing spaces"}\n\n';
    const events = parseHuntSSEChunk(chunk);
    expect(events[0]).toMatchObject({ type: "error", message: "trailing spaces" });
  });
});
