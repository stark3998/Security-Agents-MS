// src/auth/MsalAuthProvider.tsx
// Lazy-loaded ONLY when not in LOCAL_MODE. This is the single module that pulls
// in @azure/msal-react + the MSAL instance, so React.lazy() keeps all of MSAL
// out of the initial chunk graph.

import { MsalProvider } from "@azure/msal-react";
import type { ReactNode } from "react";
import { msalInstance } from "./msalInstance";

interface Props {
  children: ReactNode;
}

export default function MsalAuthProvider({ children }: Props) {
  return <MsalProvider instance={msalInstance}>{children}</MsalProvider>;
}
