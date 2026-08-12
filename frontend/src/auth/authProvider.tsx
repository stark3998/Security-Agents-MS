// src/auth/authProvider.tsx

import { lazy, Suspense, type ReactNode } from "react";
import { isLocal } from "./isLocal";

// MSAL is code-split: React.lazy defers loading @azure/msal-react + the instance
// until this component actually renders (i.e. only when NOT in LOCAL_MODE).
const MsalAuthProvider = lazy(() => import("./MsalAuthProvider"));

interface AuthProviderProps {
  children: ReactNode;
}

/**
 * Wraps the app in MsalProvider for Entra ID auth.
 * In LOCAL_MODE (no VITE_AZURE_CLIENT_ID or set to "local-dev-client"),
 * renders children directly — no MSAL, no redirects, MSAL never downloaded.
 */
export function AuthProvider({ children }: AuthProviderProps) {
  // eslint-disable-next-line no-console
  console.log("[auth] AuthProvider render — isLocal =", isLocal);
  if (isLocal) {
    // eslint-disable-next-line no-console
    console.warn("[auth] LOCAL branch active — MSAL disabled, NO login will trigger");
    return <>{children}</>;
  }

  return (
    <Suspense fallback={<>{children}</>}>
      <MsalAuthProvider>{children}</MsalAuthProvider>
    </Suspense>
  );
}
