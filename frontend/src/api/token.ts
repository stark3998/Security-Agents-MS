// src/api/token.ts

import { isLocal } from "../auth/isLocal";

/**
 * Resolves a Bearer token for backend API calls. In LOCAL_MODE returns null
 * immediately and never touches MSAL. Otherwise dynamically imports the MSAL
 * token provider so MSAL stays out of the initial bundle.
 *
 * Shared by `chatApi` and `projectsApi` so Bearer attach behaviour (and the
 * local-mode short-circuit) is identical across every request.
 */
export async function getToken(): Promise<string | null> {
  if (isLocal) return null;
  const { acquireToken } = await import("../auth/msalTokenProvider");
  return acquireToken();
}

/**
 * Builds request headers with a JSON content type and, when not in local mode,
 * an `Authorization: Bearer` header. In local mode the header is omitted.
 */
export async function authHeaders(): Promise<Record<string, string>> {
  const token = await getToken();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  return headers;
}
