// src/api/projectsApi.ts
//
// Typed CRUD + data-source operations for projects. Bearer attach is identical
// to chatApi (null in LOCAL_MODE) via the shared `authHeaders()` helper.
//
// SECRET SAFETY: secrets flow only *up*, inside `DataSourceInput.credential
// .clientSecret`. Responses are typed as `Project`/`DataSource` whose
// `CredentialMeta` exposes only `hasSecret` — never the secret itself.

import { authHeaders } from "./token";
import type {
  Project,
  ProjectInput,
  DataSource,
  DataSourceInput,
  TestConnectionResult,
} from "../types/projects";

const BASE = "/api/projects";

/** Friendly fallback shown when the backend rate-limits a write/test action. */
const RATE_LIMIT_MESSAGE =
  "You're doing that too often — please wait a moment and try again.";

/**
 * Builds an Error for a non-2xx `Response`. Prefers the server `detail`/`message`,
 * and for HTTP 429 (rate limited) falls back to a friendly message, optionally
 * annotated with the `Retry-After` seconds. Consumes the body when possible.
 */
async function errorFrom(res: Response): Promise<Error> {
  let detail = `HTTP ${res.status}`;
  try {
    const body = (await res.json()) as { detail?: string; message?: string };
    if (body.detail) detail = body.detail;
    else if (body.message) detail = body.message;
    else if (res.status === 429) detail = RATE_LIMIT_MESSAGE;
  } catch {
    // non-JSON error body
    if (res.status === 429) detail = RATE_LIMIT_MESSAGE;
  }

  if (res.status === 429) {
    const retryAfter = res.headers.get("Retry-After");
    const seconds = retryAfter ? Number.parseInt(retryAfter, 10) : NaN;
    if (Number.isFinite(seconds) && seconds > 0) {
      detail = `${detail} (retry in ${seconds}s)`;
    }
  }

  return new Error(detail);
}

/** Parses a JSON response, throwing a descriptive error on non-2xx. */
async function parse<T>(res: Response): Promise<T> {
  if (!res.ok) throw await errorFrom(res);
  const text = await res.text();
  if (!text) {
    throw new Error(
      "Empty response from the server — is the backend API running on port 8000?"
    );
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error("Received a malformed (non-JSON) response from the server.");
  }
}

async function request<T>(
  path: string,
  method: string,
  body?: unknown
): Promise<T> {
  const headers = await authHeaders();
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return parse<T>(res);
}

/** Response with no body (e.g. DELETE); throws on non-2xx. */
async function requestVoid(path: string, method: string): Promise<void> {
  const headers = await authHeaders();
  const res = await fetch(path, { method, headers });
  if (!res.ok) throw await errorFrom(res);
}

/** GET /api/projects */
export function listProjects(): Promise<Project[]> {
  return request<Project[]>(BASE, "GET");
}

/** GET /api/projects/{id} */
export function getProject(id: string): Promise<Project> {
  return request<Project>(`${BASE}/${encodeURIComponent(id)}`, "GET");
}

/** POST /api/projects */
export function createProject(input: ProjectInput): Promise<Project> {
  return request<Project>(BASE, "POST", input);
}

/** PUT /api/projects/{id} */
export function updateProject(
  id: string,
  input: ProjectInput
): Promise<Project> {
  return request<Project>(`${BASE}/${encodeURIComponent(id)}`, "PUT", input);
}

/** DELETE /api/projects/{id} */
export function deleteProject(id: string): Promise<void> {
  return requestVoid(`${BASE}/${encodeURIComponent(id)}`, "DELETE");
}

/**
 * POST /api/projects/{id}/datasources — returns the updated project (so callers
 * refresh both the new data source and any is_primary reshuffling server-side).
 */
export function addDataSource(
  projectId: string,
  input: DataSourceInput
): Promise<Project> {
  return request<Project>(
    `${BASE}/${encodeURIComponent(projectId)}/datasources`,
    "POST",
    input
  );
}

/** PUT /api/projects/{id}/datasources/{ds_id} */
export function updateDataSource(
  projectId: string,
  dataSourceId: string,
  input: DataSourceInput
): Promise<Project> {
  return request<Project>(
    `${BASE}/${encodeURIComponent(projectId)}/datasources/${encodeURIComponent(
      dataSourceId
    )}`,
    "PUT",
    input
  );
}

/** DELETE /api/projects/{id}/datasources/{ds_id} */
export function removeDataSource(
  projectId: string,
  dataSourceId: string
): Promise<void> {
  return requestVoid(
    `${BASE}/${encodeURIComponent(projectId)}/datasources/${encodeURIComponent(
      dataSourceId
    )}`,
    "DELETE"
  );
}

/**
 * POST /api/projects/{id}/datasources/{ds_id}/test — runs a cheap connectivity
 * probe for a single data source. Returns `{ ok, message? }`.
 */
export function testConnection(
  projectId: string,
  dataSourceId: string
): Promise<TestConnectionResult> {
  return request<TestConnectionResult>(
    `${BASE}/${encodeURIComponent(projectId)}/datasources/${encodeURIComponent(
      dataSourceId
    )}/test`,
    "POST"
  );
}

/** Re-export the DataSource type for consumers importing from the API module. */
export type { DataSource };
