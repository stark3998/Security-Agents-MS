// src/api/chatApi.ts

import { authHeaders } from "./token";
import { handleApiResponse } from "./errorHandler";

export interface ChatPayload {
  message: string;
  thread_id?: string;
  /** Selected project the fleet should run against. */
  project_id?: string;
}

/**
 * Sends a chat message to the backend and returns the raw ReadableStream for SSE processing.
 * Attaches a Bearer token when not in local mode.
 */
export async function sendChatMessage(
  payload: ChatPayload
): Promise<ReadableStream<Uint8Array>> {
  const headers = await authHeaders();

  const response = await fetch("/api/chat", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });

  await handleApiResponse(response);
  if (!response.body) throw new Error("No response body");

  return response.body;
}