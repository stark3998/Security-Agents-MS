// src/components/profile/jwt.ts
// Client-side JWT decoding for display only — this never verifies a signature.
// Purely a browser-side convenience so the profile page can show header/claims;
// the backend (src/auth/jwt_validator.py) is the only place that verifies tokens.

export interface DecodedJwt {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

/** Decodes a compact JWT's header and payload. Returns null on any malformed input. */
export function decodeJwt(token: string): DecodedJwt | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const decodePart = (part: string): Record<string, unknown> =>
      JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/")));

    return { header: decodePart(parts[0]), payload: decodePart(parts[1]) };
  } catch {
    return null;
  }
}

/** Formats a JWT numeric-date claim (seconds since epoch) as a locale string, e.g. for exp/iat/nbf. */
export function formatTimestamp(value: unknown): string {
  if (typeof value !== "number") return "N/A";
  try {
    return new Date(value * 1000).toLocaleString();
  } catch {
    return String(value);
  }
}
