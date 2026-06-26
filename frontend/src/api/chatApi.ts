// src/api/chatApi.ts

import { msalInstance } from "../auth/msalInstance";
import { apiScopes } from "../auth/msalConfig";

export interface ChatPayload {
  message: string;
  thread_id?: string;
}

async function getToken(): Promise<string | null> {
  const isLocal =
    !import.meta.env.VITE_AZURE_CLIENT_ID ||
    import.meta.env.VITE_AZURE_CLIENT_ID === "local-dev-client";

  if (isLocal) return null;

  const account = msalInstance.getActiveAccount();
  if (!account) return null;

  try {
    const result = await msalInstance.acquireTokenSilent({ scopes: apiScopes, account });
    return result.accessToken;
  } catch {
    const result = await msalInstance.acquireTokenPopup({ scopes: apiScopes });
    return result.accessToken;
  }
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
