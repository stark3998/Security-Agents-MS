// src/api/errorHandler.ts

interface ApiErrorBody {
  detail?: string;
  error_type?: string;
  correlation_id?: string;
}

/**
 * Structured error thrown by API helpers when the server returns a non-2xx
 * response. Carries the server's `detail` text, an optional `error_type` label
 * (e.g. "ValidationError", "NotFound"), and an optional `correlation_id` for
 * cross-referencing backend logs.
 *
 * @example
 * try {
 *   await handleApiResponse(response);
 * } catch (err) {
 *   if (err instanceof ApiError) {
 *     console.error(err.error_type, err.correlation_id);
 *   }
 * }
 */
export class ApiError extends Error {
  readonly error_type: string | undefined;
  readonly correlation_id: string | undefined;

  constructor(detail: string, error_type?: string, correlation_id?: string) {
    super(detail);
    this.name = "ApiError";
    this.error_type = error_type;
    this.correlation_id = correlation_id;
  }
}

/**
 * Inspects a fetch `Response` and throws `ApiError` when the status is not ok.
 * Attempts to parse the response body as JSON to extract a rich error payload;
 * falls back to the HTTP status line when the body is unavailable or non-JSON.
 *
 * @param response — the raw fetch `Response`
 * @throws ApiError when `!response.ok`
 */
export async function handleApiResponse(response: Response): Promise<void> {
  if (response.ok) return;

  const fallback = `HTTP ${response.status} ${response.statusText}`;
  let detail = fallback;
  let error_type: string | undefined;
  let correlation_id: string | undefined;

  try {
    const body = (await response.json()) as ApiErrorBody;
    detail = body.detail ?? fallback;
    error_type = body.error_type;
    correlation_id = body.correlation_id;
  } catch {
    // Body is non-JSON or empty — keep HTTP status line as detail.
  }

  throw new ApiError(detail, error_type, correlation_id);
}
