// src/api/chatApi.ts

import { isLocal } from "../auth/isLocal";

export interface ChatPayload {
  message: string;
  thread_id?: string;
}

/**
 * Resolves a Bearer token. In LOCAL_MODE returns null immediately and never
 * touches MSAL. Otherwise dynamically imports the MSAL token provider so MSAL
 * stays out of the initial bundle.
 */
async function getToken(): Promise<string | null> {
  if (isLocal) return null;
  const { acquireToken } = await import("../auth/msalTokenProvider");
  return acquireToken();
}

/**
 * Sends a chat message to the backend and returns the raw ReadableStream for SSE processing.
 * Attaches a Bearer token when not in local mode.
 */
export async function sendChatMessage(
  payload: ChatPayload
): Promise<ReadableStream<Uint8Array>> {
  const token = await getToken();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const response = await fetch("/api/chat", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });

  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  if (!response.body) throw new Error("No response body");

  return response.body;
}
