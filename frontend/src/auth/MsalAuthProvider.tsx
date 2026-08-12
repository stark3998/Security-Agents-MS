// src/auth/MsalAuthProvider.tsx
// Lazy-loaded ONLY when not in LOCAL_MODE. This is the single module that pulls
// in @azure/msal-react + the MSAL instance, so React.lazy() keeps all of MSAL
// out of the initial chunk graph.

import { MsalProvider, MsalAuthenticationTemplate } from "@azure/msal-react";
import { InteractionType } from "@azure/msal-browser";
import type { ReactNode } from "react";
import { msalInstance } from "./msalInstance";
import { loginScopes } from "./msalConfig";

interface Props {
  children: ReactNode;
}

export default function MsalAuthProvider({ children }: Props) {
  // eslint-disable-next-line no-console
  console.log("[auth] MsalAuthProvider render — gating with Redirect template; scopes:", loginScopes);
  return (
    <MsalProvider instance={msalInstance}>
      <MsalAuthenticationTemplate
        interactionType={InteractionType.Redirect}
        authenticationRequest={{ scopes: loginScopes }}
      >
        {children}
      </MsalAuthenticationTemplate>
    </MsalProvider>
  );
}
