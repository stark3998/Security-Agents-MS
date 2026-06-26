// src/hooks/useSSE.ts

import { useState, useCallback, useRef } from "react";
import { sendChatMessage } from "../api/chatApi";
import type { Message, TraceStep, SSEEventType } from "../types/events";

function parseSSELines(chunk: string): Array<{ type: string; data: string }> {
  const results: Array<{ type: string; data: string }> = [];
  const blocks = chunk.split("\n\n");
  for (const block of blocks) {
    const lines = block.trim().split("\n");
    let type = "message";
    let data = "";
    for (const line of lines) {
      if (line.startsWith("event: ")) type = line.slice(7).trim();
      if (line.startsWith("data: ")) data = line.slice(6).trim();
    }
    if (data) results.push({ type, data });
  }
  return results;
}

/**
 * Central hook for SSE-based chat with the backend.
 * Manages chat messages, workflow trace steps, and streaming state.
 */
export function useSSE() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [workflowTrace, setWorkflowTrace] = useState<TraceStep[]>([]);
  const [isStreaming, setIsStreaming] = useState(false);
  const stepCounterRef = useRef(0);

  const addTraceStep = useCallback(
    (type: SSEEventType, label: string, status: "running" | "done" = "running"): string => {
      const step: TraceStep = {
        id: `step-${++stepCounterRef.current}`,
        type,
        label,
        status,
        timestamp: Date.now(),
      };
      setWorkflowTrace((prev) => [...prev, step]);
      return step.id;
    },
    []
  );

  const completeTraceStep = useCallback((label: string) => {
    setWorkflowTrace((prev) =>
      prev.map((s) => (s.label === label ? { ...s, status: "done" } : s))
    );
  }, []);

  const sendMessage = useCallback(
    async (text: string) => {
      if (isStreaming) return;

      const userMsg: Message = {
        id: `msg-${Date.now()}`,
        role: "user",
        content: text,
        timestamp: Date.now(),
      };
      setMessages((prev) => [...prev, userMsg]);
      setWorkflowTrace([]);
      setIsStreaming(true);

      let assistantContent = "";
      const assistantMsgId = `msg-${Date.now() + 1}`;

      function handleSSEEvent(type: SSEEventType, payload: Record<string, unknown>) {
        switch (type) {
          case "agent_transfer": {
            const from = payload.from as string;
            const to = payload.to as string;
            addTraceStep("agent_transfer", `${from} → ${to}`);
            break;
          }
          case "tool_call": {
            const tool = payload.tool as string;
            addTraceStep("tool_call", `⚡ ${tool}`);
            break;
          }
          case "tool_result": {
            const tool = payload.tool as string;
            completeTraceStep(`⚡ ${tool}`);
            addTraceStep("tool_result", `✓ ${tool}`, "done");
            break;
          }
          case "agent_message": {
            const chunk = payload.text as string;
            assistantContent += chunk;
            setMessages((prev) => {
              const existing = prev.find((m) => m.id === assistantMsgId);
              if (existing) {
                return prev.map((m) =>
                  m.id === assistantMsgId ? { ...m, content: assistantContent } : m
                );
              }
              return [
                ...prev,
                {
                  id: assistantMsgId,
                  role: "assistant" as const,
                  content: assistantContent,
                  timestamp: Date.now(),
                },
              ];
            });
            break;
          }
          case "done": {
            const response = payload.response as string;
            if (response) {
              setMessages((prev) => {
                const existing = prev.find((m) => m.id === assistantMsgId);
                if (existing) {
                  return prev.map((m) =>
                    m.id === assistantMsgId ? { ...m, content: response } : m
                  );
                }
                return [
                  ...prev,
                  {
                    id: assistantMsgId,
                    role: "assistant" as const,
                    content: response,
                    timestamp: Date.now(),
                  },
                ];
              });
            }
            break;
          }
        }
      }

      try {
        const stream = await sendChatMessage({ message: text });
        const reader = stream.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });

          // Process complete SSE blocks (delimited by \n\n)
          const parts = buffer.split("\n\n");
          buffer = parts.pop() ?? "";

          for (const part of parts) {
            const events = parseSSELines(part + "\n\n");
            for (const { type, data } of events) {
              try {
                const parsed = JSON.parse(data) as Record<string, unknown>;
                handleSSEEvent(type as SSEEventType, parsed);
              } catch {
                // ignore malformed SSE data
              }
            }
          }
        }
      } catch (err) {
        console.error("SSE stream error:", err);
      } finally {
        setIsStreaming(false);
      }
    },
    [isStreaming, addTraceStep, completeTraceStep]
  );

  const clearChat = useCallback(() => {
    setMessages([]);
    setWorkflowTrace([]);
  }, []);

  return { messages, workflowTrace, isStreaming, sendMessage, clearChat };
}
