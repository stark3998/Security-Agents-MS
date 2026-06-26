// src/auth/authProvider.tsx

import React from "react";
import { MsalProvider } from "@azure/msal-react";
import { msalInstance } from "./msalInstance";

interface AuthProviderProps {
  children: React.ReactNode;
}

/**
 * Wraps the app in MsalProvider for Entra ID auth.
 * In LOCAL_MODE (no VITE_AZURE_CLIENT_ID or set to "local-dev-client"),
 * renders children directly — no MSAL, no redirects.
 */
export function AuthProvider({ children }: AuthProviderProps) {
  const isLocal =
    !import.meta.env.VITE_AZURE_CLIENT_ID ||
    import.meta.env.VITE_AZURE_CLIENT_ID === "local-dev-client";

  if (isLocal) {
    return <>{children}</>;
  }

  return <MsalProvider instance={msalInstance}>{children}</MsalProvider>;
}
