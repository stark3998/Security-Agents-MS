// src/auth/isLocal.ts

/**
 * LOCAL_MODE detection. True when no Entra client id is configured (or it is the
 * placeholder). In local mode MSAL is never loaded and no auth token is fetched.
 * Kept in its own tiny module (no MSAL imports) so both the auth layer and the
 * API layer can import it without pulling MSAL into the initial chunk.
 */
export const isLocal =
  !import.meta.env.VITE_AZURE_CLIENT_ID ||
  import.meta.env.VITE_AZURE_CLIENT_ID === "local-dev-client";

// eslint-disable-next-line no-console
console.log(
  "[auth] isLocal =", isLocal,
  "| VITE_AZURE_CLIENT_ID =", import.meta.env.VITE_AZURE_CLIENT_ID,
  "| VITE_AZURE_TENANT_ID =", import.meta.env.VITE_AZURE_TENANT_ID,
  "| VITE_ENTRA_AUDIENCE =", import.meta.env.VITE_ENTRA_AUDIENCE,
);
