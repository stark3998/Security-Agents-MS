// src/auth/msalConfig.ts

import { Configuration, LogLevel } from "@azure/msal-browser";

// Trailing slash matches the registered SPA redirect URI; Entra rejects a
// slash-mismatched URI with AADSTS9002326 on cross-origin token redemption.
const redirectUri = window.location.origin + "/";

export const msalConfig: Configuration = {
  auth: {
    clientId: import.meta.env.VITE_AZURE_CLIENT_ID ?? "local-dev-client",
    authority: `https://login.microsoftonline.com/${import.meta.env.VITE_AZURE_TENANT_ID ?? "common"}`,
    redirectUri,
    postLogoutRedirectUri: redirectUri,
    navigateToLoginRequestUrl: true,
  },
  cache: {
    cacheLocation: "sessionStorage",
    storeAuthStateInCookie: false,
  },
  system: {
    loggerOptions: {
      logLevel: LogLevel.Warning,
    },
  },
};

// Base OIDC/Graph scopes for interactive login. The backend validates the
// ID token (aud = client id), so we log in with these scopes and send the ID
// token rather than requesting a custom API access token (aud = api://...).
export const loginScopes = ["openid", "profile", "User.Read"];
