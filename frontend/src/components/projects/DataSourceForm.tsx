// src/components/projects/DataSourceForm.tsx
//
// Declaratively renders a data-source create/edit form from a connector
// descriptor. Config fields, a credential-mode toggle (MI vs SP), and — only
// for SP — a write-only clientId + clientSecret.
//
// SECRET RULE (hard constraint):
//   `clientSecret` is component-local state and is ALWAYS empty on mount, even
//   when editing an existing SP data source (placeholder: "leave blank to
//   keep"). It uses type=password autoComplete=off, is included in the payload
//   ONLY when non-empty, and is cleared immediately after a successful save. It
//   is never written to context, refs, or localStorage.

import { useMemo, useState, useId, type FormEvent } from "react";
import { m } from "motion/react";
import type {
  ConnectorType,
  CredentialMode,
  DataSource,
  DataSourceInput,
} from "../../types/projects";
import { CONNECTORS } from "./connectorMeta";

const fieldClass =
  "w-full mt-1 rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-sm text-fg placeholder:text-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-primary";

interface Props {
  type: ConnectorType;
  /** Existing data source when editing; undefined when adding. */
  existing?: DataSource;
  /** Persists the built input. Returns a promise so we can show a busy state. */
  onSubmit: (input: DataSourceInput) => Promise<void>;
  onCancel: () => void;
}

/**
 * Pulls the flat config record out of an existing data source. Config values are
 * non-secret resource ids, so pre-filling them is safe.
 */
function initialConfig(existing: DataSource | undefined): Record<string, string> {
  if (!existing) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(existing.config)) {
    out[k] = String(v);
  }
  return out;
}

export function DataSourceForm({ type, existing, onSubmit, onCancel }: Props) {
  const descriptor = CONNECTORS[type];
  const uid = useId();

  const [displayName, setDisplayName] = useState(existing?.displayName ?? "");
  const [config, setConfig] = useState<Record<string, string>>(() =>
    initialConfig(existing)
  );
  const [mode, setMode] = useState<CredentialMode>(
    existing?.credential.mode ?? "managed_identity"
  );
  const [clientId, setClientId] = useState(existing?.credential.clientId ?? "");
  const [tenantId, setTenantId] = useState(existing?.credential.tenantId ?? "");
  // NEVER prefilled — always blank, even when editing an SP data source.
  const [clientSecret, setClientSecret] = useState("");
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const hasSecret = existing?.credential.hasSecret ?? false;

  const setField = (key: string, value: string) =>
    setConfig((prev) => ({ ...prev, [key]: value }));

  const isValid = useMemo(() => {
    if (!displayName.trim()) return false;
    for (const f of descriptor.configFields) {
      if (f.required && !config[f.key]?.trim()) return false;
    }
    return true;
  }, [displayName, config, descriptor.configFields]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!isValid || busy) return;

    // Build the write payload. clientSecret is included ONLY when non-empty.
    const input: DataSourceInput = {
      type,
      displayName: displayName.trim(),
      isPrimary: existing?.isPrimary ?? false,
      enabled,
      config,
      credential: {
        mode,
        ...(mode === "service_principal"
          ? {
              clientId: clientId.trim() || undefined,
              tenantId: tenantId.trim() || undefined,
              ...(clientSecret ? { clientSecret } : {}),
            }
          : {}),
      },
    };

    setBusy(true);
    setFormError(null);
    try {
      await onSubmit(input);
      // Clear the secret from local state immediately after save.
      setClientSecret("");
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to save");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="mt-3 space-y-3 rounded-lg border border-border bg-surface-2 p-3"
    >
      {/* Display name */}
      <div>
        <label
          htmlFor={`${uid}-name`}
          className="text-[11px] font-medium text-muted"
        >
          Display name
        </label>
        <input
          id={`${uid}-name`}
          type="text"
          value={displayName}
          onChange={(e) => setDisplayName(e.target.value)}
          placeholder={`My ${descriptor.label}`}
          className={fieldClass}
        />
      </div>

      {/* Config fields — rendered declaratively from the descriptor */}
      {descriptor.configFields.map((f) => (
        <div key={f.key}>
          <label
            htmlFor={`${uid}-${f.key}`}
            className="text-[11px] font-medium text-muted"
          >
            {f.label}
            {f.required && <span className="text-severity-critical"> *</span>}
          </label>
          <input
            id={`${uid}-${f.key}`}
            type="text"
            value={config[f.key] ?? ""}
            onChange={(e) => setField(f.key, e.target.value)}
            placeholder={f.placeholder}
            className={fieldClass}
          />
        </div>
      ))}

      {/* Credential mode toggle */}
      {descriptor.supportsServicePrincipal && (
        <fieldset>
          <legend className="text-[11px] font-medium text-muted">
            Credentials
          </legend>
          <div
            role="radiogroup"
            aria-label="Credential mode"
            className="mt-1 grid grid-cols-2 gap-2"
          >
            <ModeOption
              id={`${uid}-mi`}
              label="Managed Identity"
              checked={mode === "managed_identity"}
              onSelect={() => setMode("managed_identity")}
            />
            <ModeOption
              id={`${uid}-sp`}
              label="Service Principal"
              checked={mode === "service_principal"}
              onSelect={() => setMode("service_principal")}
            />
          </div>
        </fieldset>
      )}

      {/* Service-principal credentials (write-only secret) */}
      {mode === "service_principal" && (
        <div className="space-y-3">
          <div>
            <label
              htmlFor={`${uid}-clientId`}
              className="text-[11px] font-medium text-muted"
            >
              Client ID
            </label>
            <input
              id={`${uid}-clientId`}
              type="text"
              autoComplete="off"
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              placeholder="00000000-0000-0000-0000-000000000000"
              className={fieldClass}
            />
          </div>
          <div>
            <label
              htmlFor={`${uid}-tenantId`}
              className="text-[11px] font-medium text-muted"
            >
              Tenant ID
            </label>
            <input
              id={`${uid}-tenantId`}
              type="text"
              autoComplete="off"
              value={tenantId}
              onChange={(e) => setTenantId(e.target.value)}
              placeholder="00000000-0000-0000-0000-000000000000"
              className={fieldClass}
            />
          </div>
          <div>
            <label
              htmlFor={`${uid}-secret`}
              className="flex items-center gap-1.5 text-[11px] font-medium text-muted"
            >
              Client secret
              {hasSecret && (
                <span className="rounded bg-severity-low/15 px-1.5 py-0.5 text-[10px] font-semibold text-severity-low">
                  secret set ✓
                </span>
              )}
            </label>
            <input
              id={`${uid}-secret`}
              type="password"
              autoComplete="off"
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
              placeholder={
                hasSecret ? "•••••• leave blank to keep" : "Enter client secret"
              }
              className={fieldClass}
            />
            <p className="mt-1 text-[10px] leading-tight text-muted">
              Sent to the server only. Stored in Key Vault, never returned or
              kept in the browser.
            </p>
          </div>
        </div>
      )}

      {/* Enabled toggle */}
      <label className="flex items-center gap-2 text-xs font-medium text-fg">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
          className="h-4 w-4 rounded border-border bg-surface-2 text-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        />
        Enabled
      </label>

      {formError && (
        <p role="alert" className="text-xs text-severity-critical">
          {formError}
        </p>
      )}

      <div className="flex items-center justify-end gap-2 pt-1">
        <button
          type="button"
          onClick={onCancel}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs font-medium text-fg transition-colors hover:bg-surface-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          Cancel
        </button>
        <m.button
          type="submit"
          disabled={!isValid || busy}
          whileTap={isValid && !busy ? { scale: 0.97 } : undefined}
          className="rounded-lg bg-primary px-3 py-1.5 text-xs font-semibold text-primary-fg transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-surface-2"
        >
          {busy ? "Saving…" : existing ? "Save changes" : "Add data source"}
        </m.button>
      </div>
    </form>
  );
}

interface ModeOptionProps {
  id: string;
  label: string;
  checked: boolean;
  onSelect: () => void;
}

/** A radio-styled toggle button for a credential mode. */
function ModeOption({ id, label, checked, onSelect }: ModeOptionProps) {
  return (
    <button
      id={id}
      type="button"
      role="radio"
      aria-checked={checked}
      onClick={onSelect}
      className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
        checked
          ? "border-primary/50 bg-primary/10 text-primary-chip"
          : "border-border bg-surface text-muted hover:text-fg"
      }`}
    >
      {label}
    </button>
  );
}
