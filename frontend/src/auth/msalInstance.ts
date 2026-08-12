// src/auth/msalInstance.ts
// Singleton MSAL instance — imported by both authProvider.tsx and chatApi.ts
// to avoid circular dependencies.

import { PublicClientApplication, EventType } from "@azure/msal-browser";
import { msalConfig } from "./msalConfig";

export const msalInstance = new PublicClientApplication(msalConfig);

msalInstance.initialize().then(() => {
  const accounts = msalInstance.getAllAccounts();
  // eslint-disable-next-line no-console
  console.log(
    "[auth] MSAL initialized — clientId:", msalConfig.auth.clientId,
    "| authority:", msalConfig.auth.authority,
    "| redirectUri:", msalConfig.auth.redirectUri,
    "| cached accounts:", accounts.length,
  );
  if (accounts.length > 0) {
    msalInstance.setActiveAccount(accounts[0]);
  }
  msalInstance.addEventCallback((event) => {
    // eslint-disable-next-line no-console
    console.log("[auth] MSAL event:", event.eventType);
    if (event.eventType === EventType.LOGIN_SUCCESS && event.payload) {
      const payload = event.payload as {
        account: Parameters<typeof msalInstance.setActiveAccount>[0];
      };
      msalInstance.setActiveAccount(payload.account);
    }
  });
});
