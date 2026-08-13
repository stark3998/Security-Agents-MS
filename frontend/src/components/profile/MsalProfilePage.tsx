// src/components/profile/MsalProfilePage.tsx
// Lazy-loaded ONLY when not in LOCAL_MODE (see ProfilePage.tsx). This is the
// single module that pulls in @azure/msal-react + @azure/msal-browser for the
// profile feature, mirroring auth/MsalAuthProvider.tsx's split so LOCAL_MODE
// never downloads MSAL.

import { useCallback, useEffect, useMemo, useState } from "react";
import { useMsal } from "@azure/msal-react";
import { InteractionRequiredAuthError, type AccountInfo } from "@azure/msal-browser";
import { loginScopes } from "../../auth/msalConfig";
import { KeyIcon, RetryIcon, ShieldIcon, UserIcon } from "../ui/icons";
import { TokenCard } from "./TokenCard";

interface Tokens {
  idToken: string | null;
  accessToken: string | null;
  graphToken: string | null;
}

const EMPTY_TOKENS: Tokens = { idToken: null, accessToken: null, graphToken: null };

function Field({
  label,
  value,
  mono,
  className,
}: {
  label: string;
  value?: string | null;
  mono?: boolean;
  className?: string;
}) {
  return (
    <div className={className}>
      <dt className="text-xs text-muted">{label}</dt>
      <dd className={mono ? "break-all font-mono text-xs text-fg" : "text-sm text-fg"}>{value || "N/A"}</dd>
    </div>
  );
}

function RawSection({ label, json }: { label: string; json: unknown }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-t border-border first:border-t-0">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="w-full rounded py-2.5 text-left text-sm text-muted transition-colors hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        {open ? "Hide" : "Show"} {label}
      </button>
      {open && (
        <pre className="mb-3 max-h-80 overflow-auto rounded-lg border border-border bg-surface-2 p-3 text-[11px] leading-relaxed text-fg">
          {JSON.stringify(json, null, 2)}
        </pre>
      )}
    </div>
  );
}

export default function MsalProfilePage() {
  const { instance, accounts } = useMsal();
  const account: AccountInfo | null = accounts[0] ?? null;

  const [tokens, setTokens] = useState<Tokens>(EMPTY_TOKENS);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const acquireTokens = useCallback(async () => {
    if (!account) return;
    setRefreshing(true);
    setError(null);
    try {
      const result = await instance.acquireTokenSilent({ scopes: loginScopes, account, forceRefresh: true });

      let graphToken: string | null = null;
      try {
        const graphResult = await instance.acquireTokenSilent({
          scopes: ["https://graph.microsoft.com/.default"],
          account,
          forceRefresh: true,
        });
        graphToken = graphResult.accessToken;
      } catch (graphErr) {
        if (!(graphErr instanceof InteractionRequiredAuthError)) {
          // eslint-disable-next-line no-console
          console.warn("[profile] Graph token unavailable:", graphErr);
        }
        graphToken = null;
      }

      setTokens({ idToken: result.idToken, accessToken: result.accessToken, graphToken });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to acquire tokens");
    } finally {
      setRefreshing(false);
    }
  }, [instance, account]);

  useEffect(() => {
    void acquireTokens();
    // Re-run only when the active account identity changes, not on every
    // acquireTokens identity change (it's recreated whenever tokens/error do).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [account?.homeAccountId]);

  const claims = useMemo(() => (account?.idTokenClaims ?? {}) as Record<string, unknown>, [account]);
  const roles = useMemo(() => {
    const raw = claims.roles;
    return Array.isArray(raw) ? raw.map(String) : [];
  }, [claims]);
  const isAdmin = roles.includes("admin");

  if (!account) {
    return (
      <div className="mx-auto max-w-2xl px-6 py-16 text-center text-muted">
        No active Entra account found. Sign in to view your profile.
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-3xl px-6 py-8">
      <div className="mb-6 flex items-center gap-2.5">
        <span className="grid h-8 w-8 place-items-center rounded-lg bg-primary/12 text-primary ring-1 ring-primary/25">
          <UserIcon width={17} height={17} />
        </span>
        <h1 className="text-lg font-semibold tracking-tight text-fg">User Profile</h1>
      </div>

      {/* Account information */}
      <section className="mb-4 rounded-xl border border-border bg-surface p-4 shadow-sm">
        <header className="mb-3 flex items-center gap-2">
          <ShieldIcon width={15} height={15} className="text-muted" />
          <h2 className="text-xs font-semibold uppercase tracking-wide text-fg">Account Information</h2>
        </header>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2">
          <Field label="Name" value={account.name} />
          <Field label="Username / UPN" value={account.username} />
          <Field label="Tenant ID" value={account.tenantId} mono />
          <Field label="Local Account ID" value={account.localAccountId} mono />
          <Field label="Home Account ID" value={account.homeAccountId} mono className="sm:col-span-2" />
          <Field label="Environment" value={account.environment} />
        </dl>
      </section>

      {/* Roles & claims */}
      <section className="mb-4 rounded-xl border border-border bg-surface p-4 shadow-sm">
        <header className="mb-3 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldIcon width={15} height={15} className="text-muted" />
            <h2 className="text-xs font-semibold uppercase tracking-wide text-fg">Roles &amp; Claims</h2>
          </div>
          {isAdmin ? (
            <span className="rounded-md border border-severity-low/30 bg-severity-low/10 px-2 py-0.5 text-[11px] font-medium text-severity-low">
              Admin
            </span>
          ) : (
            <span className="rounded-md border border-border bg-surface-2 px-2 py-0.5 text-[11px] font-medium text-muted">
              Standard user
            </span>
          )}
        </header>
        {roles.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {roles.map((role) => (
              <span
                key={role}
                className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                  role === "admin"
                    ? "border-severity-low/30 bg-severity-low/10 text-severity-low"
                    : "border-border bg-surface-2 text-muted"
                }`}
              >
                {role}
              </span>
            ))}
          </div>
        ) : (
          <p className="text-sm text-muted">
            No app roles found in the token&apos;s <code className="font-mono">roles</code> claim.
          </p>
        )}
      </section>

      {/* Refresh */}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={() => void acquireTokens()}
          disabled={refreshing}
          className="flex items-center gap-1.5 rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm font-medium text-muted transition-colors hover:border-primary/50 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RetryIcon width={15} height={15} />
          {refreshing ? "Refreshing…" : "Refresh tokens"}
        </button>
        {error && <span className="text-sm text-severity-critical">{error}</span>}
      </div>

      <TokenCard title="ID Token" token={tokens.idToken} />
      <TokenCard title="Access Token" token={tokens.accessToken} />
      <TokenCard title="Graph Token" token={tokens.graphToken} />

      {/* Raw dump */}
      <section className="mb-4 rounded-xl border border-border bg-surface p-4 shadow-sm">
        <header className="mb-3 flex items-center gap-2">
          <KeyIcon width={15} height={15} className="text-muted" />
          <h2 className="text-xs font-semibold uppercase tracking-wide text-fg">Raw Data</h2>
        </header>
        <RawSection label="raw account object" json={account} />
        <RawSection label="raw ID token claims" json={claims} />
      </section>
    </div>
  );
}
