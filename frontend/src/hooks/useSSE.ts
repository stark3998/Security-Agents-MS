// src/hooks/useSSE.ts

import { useState, useCallback, useRef } from "react";
import { sendChatMessage } from "../api/chatApi";
import { useProject } from "../context/ProjectProvider";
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
 *
 * Performance: `agent_message` tokens are accumulated into a ref buffer and
 * flushed via a single requestAnimationFrame, coalescing many tokens into at
 * most one React render per frame instead of one render per token.
 */
export function useSSE() {
  const { selectedProjectId } = useProject();
  const [messages, setMessages] = useState<Message[]>([]);
  const [workflowTrace, setWorkflowTrace] = useState<TraceStep[]>([]);
  const [isStreaming, setIsStreaming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const stepCounterRef = useRef(0);

  // rAF batching state for streamed assistant tokens.
  const rafIdRef = useRef<number | null>(null);
  const pendingContentRef = useRef<string>("");

  // Last user prompt, retained so a failed stream can be retried.
  const lastUserMessageRef = useRef<string | null>(null);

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
      setError(null);
      setIsStreaming(true);
      lastUserMessageRef.current = text;

      let assistantContent = "";
      const assistantMsgId = `msg-${Date.now() + 1}`;

      // Reset batching buffers for this stream.
      pendingContentRef.current = "";
      rafIdRef.current = null;

      // Commit the latest accumulated content into the assistant message in one
      // setMessages call. Runs at most once per animation frame.
      const commitPending = () => {
        rafIdRef.current = null;
        const content = pendingContentRef.current;
        setMessages((prev) => {
          const existing = prev.find((m) => m.id === assistantMsgId);
          if (existing) {
            return prev.map((m) =>
              m.id === assistantMsgId ? { ...m, content } : m
            );
          }
          return [
            ...prev,
            {
              id: assistantMsgId,
              role: "assistant" as const,
              content,
              timestamp: Date.now(),
            },
          ];
        });
      };

      const scheduleFlush = () => {
        if (rafIdRef.current !== null) return;
        rafIdRef.current = requestAnimationFrame(commitPending);
      };

      // Cancel any queued frame and synchronously flush the final content so no
      // trailing tokens are dropped.
      const flushNow = (finalContent?: string) => {
        if (rafIdRef.current !== null) {
          cancelAnimationFrame(rafIdRef.current);
          rafIdRef.current = null;
        }
        if (finalContent !== undefined) pendingContentRef.current = finalContent;
        commitPending();
      };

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
          case "approval_required": {
            const tool = payload.tool as string;
            addTraceStep("approval_required", `Approval required: ${tool}`, "done");
            break;
          }
          case "agent_message": {
            const chunk = payload.text as string;
            assistantContent += chunk;
            pendingContentRef.current = assistantContent;
            scheduleFlush();
            break;
          }
          case "done": {
            const response = payload.response as string;
            if (response) {
              assistantContent = response;
              flushNow(response);
            } else {
              // No override text: flush any buffered tokens immediately.
              flushNow();
            }
            break;
          }
        }
      }

      try {
        const stream = await sendChatMessage({
          message: text,
          project_id: selectedProjectId ?? undefined,
        });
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
        // Surface a visible, retryable error in the chat flow.
        const detail = err instanceof Error ? err.message : "Unknown error";
        setError(`The request failed (${detail}). Please try again.`);
      } finally {
        // Ensure any buffered tokens are committed and no frame is left pending.
        flushNow();
        setIsStreaming(false);
      }
    },
    [isStreaming, addTraceStep, completeTraceStep, selectedProjectId]
  );

  const clearChat = useCallback(() => {
    if (rafIdRef.current !== null) {
      cancelAnimationFrame(rafIdRef.current);
      rafIdRef.current = null;
    }
    pendingContentRef.current = "";
    lastUserMessageRef.current = null;
    setMessages([]);
    setWorkflowTrace([]);
    setError(null);
  }, []);

  // Retry the last failed prompt. The prior user bubble is removed so sendMessage
  // re-adds a single one (it is the single source of truth for message state).
  const retry = useCallback(() => {
    const last = lastUserMessageRef.current;
    if (last === null || isStreaming) return;
    setError(null);
    setMessages((prev) => {
      const idx = [...prev].reverse().findIndex((m) => m.role === "user");
      if (idx === -1) return prev;
      const removeAt = prev.length - 1 - idx;
      return prev.filter((_, i) => i !== removeAt);
    });
    void sendMessage(last);
  }, [isStreaming, sendMessage]);

  return { messages, workflowTrace, isStreaming, error, sendMessage, clearChat, retry };
}
