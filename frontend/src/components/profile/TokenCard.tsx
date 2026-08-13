// src/components/profile/TokenCard.tsx
// Displays one token (ID / Access / Graph): valid/expired badge, show/hide +
// copy, and collapsible decoded header/claims. No MSAL imports — this only
// ever receives a raw token string, so it's safe to render from the
// MSAL-dependent profile page without adding another MSAL entry point.

import { useMemo, useState } from "react";
import { decodeJwt, formatTimestamp } from "./jwt";
import { CopyIcon, EyeIcon, EyeOffIcon, KeyIcon } from "../ui/icons";

interface Props {
  title: string;
  token: string | null;
}

type Section = "header" | "claims" | null;

export function TokenCard({ title, token }: Props) {
  const [visible, setVisible] = useState(false);
  const [copied, setCopied] = useState(false);
  const [openSection, setOpenSection] = useState<Section>("claims");
  const decoded = useMemo(() => (token ? decodeJwt(token) : null), [token]);

  const copyToken = async () => {
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable (e.g. insecure context) — silently no-op.
    }
  };

  if (!token) {
    return (
      <section className="mb-4 flex items-center gap-2 rounded-xl border border-border bg-surface p-4 shadow-sm">
        <KeyIcon width={15} height={15} className="text-muted" />
        <h3 className="text-sm font-medium text-fg">{title}</h3>
        <span className="ml-auto rounded-md border border-border bg-surface-2 px-2 py-0.5 text-[11px] font-medium text-muted">
          Not available
        </span>
      </section>
    );
  }

  const exp = decoded?.payload.exp;
  const isExpired = typeof exp === "number" && exp * 1000 < Date.now();

  return (
    <section className="mb-4 rounded-xl border border-border bg-surface p-4 shadow-sm">
      <header className="mb-3 flex flex-wrap items-center gap-2">
        <KeyIcon width={15} height={15} className="text-muted" />
        <h3 className="text-sm font-medium text-fg">{title}</h3>
        <span
          className={`rounded-md border px-2 py-0.5 text-[11px] font-medium ${
            isExpired
              ? "border-severity-critical/30 bg-severity-critical/10 text-severity-critical"
              : "border-severity-low/30 bg-severity-low/10 text-severity-low"
          }`}
        >
          {isExpired ? "Expired" : "Valid"}
        </span>
        <div className="ml-auto flex items-center gap-1">
          {copied && <span className="text-[11px] text-severity-low">Copied</span>}
          <button
            type="button"
            onClick={() => setVisible((v) => !v)}
            aria-label={visible ? `Hide ${title}` : `Show ${title}`}
            className="grid h-7 w-7 place-items-center rounded-md text-muted transition-colors hover:bg-surface-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            {visible ? <EyeOffIcon width={14} height={14} /> : <EyeIcon width={14} height={14} />}
          </button>
          <button
            type="button"
            onClick={() => void copyToken()}
            aria-label={`Copy ${title}`}
            className="grid h-7 w-7 place-items-center rounded-md text-muted transition-colors hover:bg-surface-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <CopyIcon width={14} height={14} />
          </button>
        </div>
      </header>

      {visible && (
        <p className="mb-3 break-all rounded-lg border border-border bg-surface-2 p-2 font-mono text-[11px] leading-relaxed text-fg">
          {token}
        </p>
      )}

      {decoded && (
        <div className="space-y-1">
          <button
            type="button"
            onClick={() => setOpenSection((s) => (s === "header" ? null : "header"))}
            aria-expanded={openSection === "header"}
            className="flex w-full items-center justify-between rounded px-1 py-1.5 text-left text-xs font-semibold text-fg hover:text-primary-chip focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            Header
          </button>
          {openSection === "header" && (
            <pre className="mb-2 max-h-56 overflow-auto rounded-lg border border-border bg-surface-2 p-2 text-[11px] leading-relaxed text-fg">
              {JSON.stringify(decoded.header, null, 2)}
            </pre>
          )}

          <button
            type="button"
            onClick={() => setOpenSection((s) => (s === "claims" ? null : "claims"))}
            aria-expanded={openSection === "claims"}
            className="flex w-full items-center justify-between rounded px-1 py-1.5 text-left text-xs font-semibold text-fg hover:text-primary-chip focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            Claims ({Object.keys(decoded.payload).length})
          </button>
          {openSection === "claims" && (
            <dl className="max-h-72 space-y-1 overflow-auto rounded-lg border border-border bg-surface-2 p-2 text-xs">
              {Object.entries(decoded.payload).map(([key, value]) => (
                <div key={key} className="flex flex-wrap gap-x-2 border-b border-border/60 pb-1 last:border-0">
                  <dt className="font-mono text-muted">{key}</dt>
                  <dd className="min-w-0 flex-1 break-all text-fg">
                    {key === "exp" || key === "iat" || key === "nbf" ? (
                      <>
                        {formatTimestamp(value)} <span className="text-muted">({String(value)})</span>
                      </>
                    ) : typeof value === "object" && value !== null ? (
                      JSON.stringify(value)
                    ) : (
                      String(value)
                    )}
                  </dd>
                </div>
              ))}
            </dl>
          )}
        </div>
      )}
    </section>
  );
}
