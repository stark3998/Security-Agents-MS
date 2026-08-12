// src/auth/msalTokenProvider.ts
// Token acquisition logic isolated in its own module so chatApi.ts can
// `await import()` it only when NOT in LOCAL_MODE — keeping MSAL out of the
// initial chunk graph. Never call this in local mode.

import { msalInstance } from "./msalInstance";
import { loginScopes } from "./msalConfig";

/**
 * Acquires the ID token silently, falling back to a popup only if silent
 * acquisition fails. Returns null when there is no active account. The backend
 * validates the ID token (aud = client id), so we send idToken, not accessToken.
 */
export async function acquireToken(): Promise<string | null> {
  const account = msalInstance.getActiveAccount();
  if (!account) return null;

  try {
    const result = await msalInstance.acquireTokenSilent({ scopes: loginScopes, account });
    return result.idToken;
  } catch {
    const result = await msalInstance.acquireTokenPopup({ scopes: loginScopes });
    return result.idToken;
  }
}
