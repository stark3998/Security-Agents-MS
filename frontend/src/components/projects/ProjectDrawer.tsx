// src/components/projects/ProjectDrawer.tsx
//
// Right-side configuration drawer (role=dialog, aria-modal). Two modes:
//   - "create": collect a name/description, create the project, then flip to
//     "manage" so data sources can be added.
//   - "manage": edit the project and manage its data sources per connector.
//
// SECRET SAFETY: this component only ever renders non-secret metadata plus a
// "secret set ✓" pill derived from `credential.hasSecret`, alongside the Key
// Vault name + secret id (reference-only pointers, never the secret value).
// Secrets are entered and cleared entirely inside DataSourceForm; nothing
// here reads or stores one.

import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { AnimatePresence, m } from "motion/react";
import { useProject } from "../../context/ProjectProvider";
import { CONNECTORS, CONNECTOR_ORDER } from "./connectorMeta";
import { DataSourceForm } from "./DataSourceForm";
import { SectionCard } from "../ui/SectionCard";
import {
  CloseIcon,
  PlusIcon,
  EditIcon,
  TrashIcon,
  StarIcon,
  CheckIcon,
} from "../ui/icons";
import type {
  ConnectorType,
  DataSource,
  DataSourceInput,
  TestConnectionResult,
} from "../../types/projects";

const fieldClass =
  "w-full mt-1 rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-sm text-fg placeholder:text-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-primary";

/** Shortens a secret id for inline display; full value is available via title. */
function truncateSecretId(id: string): string {
  return id.length > 16 ? `${id.slice(0, 9)}...${id.slice(-4)}` : id;
}

export type DrawerMode = "create" | "manage";

interface Props {
  open: boolean;
  mode: DrawerMode;
  /** Project to manage (ignored in create mode). */
  projectId: string | null;
  onClose: () => void;
}

export function ProjectDrawer({ open, mode, projectId, onClose }: Props) {
  return (
    <AnimatePresence>
      {open && (
        <DrawerBody
          key="drawer"
          mode={mode}
          projectId={projectId}
          onClose={onClose}
        />
      )}
    </AnimatePresence>
  );
}

interface BodyProps {
  mode: DrawerMode;
  projectId: string | null;
  onClose: () => void;
}

function DrawerBody({ mode, projectId, onClose }: BodyProps) {
  const { projects, create, update } = useProject();

  // In create mode we track the newly-created project id so we can flip to
  // managing its data sources without closing the drawer.
  const [createdId, setCreatedId] = useState<string | null>(null);
  const activeId = mode === "manage" ? projectId : createdId;
  const project = useMemo(
    () => projects.find((p) => p.id === activeId) ?? null,
    [projects, activeId]
  );

  const [name, setName] = useState(project?.name ?? "");
  const [description, setDescription] = useState(project?.description ?? "");
  const [savingMeta, setSavingMeta] = useState(false);
  const [metaError, setMetaError] = useState<string | null>(null);

  const panelRef = useRef<HTMLDivElement>(null);

  // Keep the local name/description in sync when the managed project changes.
  useEffect(() => {
    setName(project?.name ?? "");
    setDescription(project?.description ?? "");
  }, [project?.id, project?.name, project?.description]);

  // Escape closes the drawer.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  // Move focus into the panel on open for keyboard users.
  useEffect(() => {
    panelRef.current?.focus();
  }, []);

  const isCreating = mode === "create" && !createdId;

  const handleMetaSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || savingMeta) return;
    setSavingMeta(true);
    setMetaError(null);
    try {
      if (isCreating) {
        const created = await create({
          name: name.trim(),
          description: description.trim() || undefined,
        });
        setCreatedId(created.id);
      } else if (activeId) {
        await update(activeId, {
          name: name.trim(),
          description: description.trim() || undefined,
        });
      }
    } catch (err) {
      setMetaError(err instanceof Error ? err.message : "Failed to save");
    } finally {
      setSavingMeta(false);
    }
  };

  return (
    <>
      {/* Scrim */}
      <m.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.18 }}
        onClick={onClose}
        aria-hidden="true"
        className="fixed inset-0 z-40 bg-canvas/60 backdrop-blur"
      />

      {/* Panel */}
      <m.div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={isCreating ? "Create project" : "Manage project"}
        tabIndex={-1}
        initial={{ x: "100%" }}
        animate={{ x: 0 }}
        exit={{ x: "100%" }}
        transition={{ type: "spring", stiffness: 380, damping: 40 }}
        className="fixed right-0 top-0 z-50 flex h-full w-[420px] max-w-full flex-col border-l border-border bg-surface shadow-lg focus:outline-none"
      >
        {/* Header */}
        <header className="flex flex-none items-center gap-3 border-b border-border px-5 py-4">
          <h2 className="flex-1 truncate text-base font-semibold text-fg">
            {isCreating ? "Create project" : project?.name ?? "Project"}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="grid h-8 w-8 flex-none place-items-center rounded-lg border border-border bg-surface-2 text-muted transition-colors hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <CloseIcon width={16} height={16} />
          </button>
        </header>

        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {/* Project metadata */}
          <form onSubmit={handleMetaSubmit} className="space-y-3">
            <div>
              <label
                htmlFor="drawer-project-name"
                className="text-[11px] font-medium text-muted"
              >
                Project name<span className="text-severity-critical"> *</span>
              </label>
              <input
                id="drawer-project-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Contoso Production"
                className={fieldClass}
              />
            </div>
            <div>
              <label
                htmlFor="drawer-project-desc"
                className="text-[11px] font-medium text-muted"
              >
                Description
              </label>
              <textarea
                id="drawer-project-desc"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Optional description"
                rows={2}
                className={`${fieldClass} resize-none`}
              />
            </div>
            {metaError && (
              <p role="alert" className="text-xs text-severity-critical">
                {metaError}
              </p>
            )}
            <div className="flex justify-end">
              <m.button
                type="submit"
                disabled={!name.trim() || savingMeta}
                whileTap={name.trim() && !savingMeta ? { scale: 0.97 } : undefined}
                className="rounded-lg bg-primary px-3 py-1.5 text-xs font-semibold text-primary-fg transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
              >
                {savingMeta
                  ? "Saving…"
                  : isCreating
                    ? "Create project"
                    : "Save project"}
              </m.button>
            </div>
          </form>

          {/* Data sources per connector — only once a project exists */}
          {isCreating ? (
            <p className="rounded-lg border border-dashed border-border bg-surface-2 px-3 py-4 text-center text-xs text-muted">
              Create the project to start adding data sources.
            </p>
          ) : project ? (
            <div className="space-y-3">
              {CONNECTOR_ORDER.map((type) => (
                <ConnectorSection
                  key={type}
                  type={type}
                  projectId={project.id}
                  dataSources={project.dataSources.filter(
                    (ds) => ds.type === type
                  )}
                />
              ))}
            </div>
          ) : null}
        </div>
      </m.div>
    </>
  );
}

interface ConnectorSectionProps {
  type: ConnectorType;
  projectId: string;
  dataSources: DataSource[];
}

function ConnectorSection({
  type,
  projectId,
  dataSources,
}: ConnectorSectionProps) {
  const { addDataSource, updateDataSource } = useProject();
  const descriptor = CONNECTORS[type];
  const Icon = descriptor.icon;

  // Which form is open: "add" for a new one, or a data source id when editing.
  const [openForm, setOpenForm] = useState<"add" | string | null>(null);
  // Surfaces add/edit failures (incl. HTTP 429 rate limiting) on-theme.
  const [actionError, setActionError] = useState<string | null>(null);

  const handleAdd = useCallback(
    async (input: DataSourceInput) => {
      setActionError(null);
      try {
        await addDataSource(projectId, input);
        setOpenForm(null);
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Failed to add data source");
      }
    },
    [addDataSource, projectId]
  );

  const handleEdit = useCallback(
    async (dataSourceId: string, input: DataSourceInput) => {
      setActionError(null);
      try {
        await updateDataSource(projectId, dataSourceId, input);
        setOpenForm(null);
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Failed to save data source");
      }
    },
    [updateDataSource, projectId]
  );

  return (
    <SectionCard
      icon={<Icon width={14} height={14} />}
      title={descriptor.label}
      subtitle={
        dataSources.length === 0
          ? "No data sources"
          : `${dataSources.length} data source${dataSources.length === 1 ? "" : "s"}`
      }
    >
      <div className="space-y-2">
        {dataSources.map((ds) =>
          openForm === ds.id ? (
            <DataSourceForm
              key={ds.id}
              type={type}
              existing={ds}
              onSubmit={(input) => handleEdit(ds.id, input)}
              onCancel={() => setOpenForm(null)}
            />
          ) : (
            <DataSourceRow
              key={ds.id}
              projectId={projectId}
              dataSource={ds}
              onEdit={() => setOpenForm(ds.id)}
            />
          )
        )}

        {openForm === "add" ? (
          <DataSourceForm
            type={type}
            onSubmit={handleAdd}
            onCancel={() => setOpenForm(null)}
          />
        ) : (
          <button
            type="button"
            onClick={() => setOpenForm("add")}
            className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-dashed border-border bg-surface-2 py-2 text-xs font-medium text-muted transition-colors hover:border-primary/50 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <PlusIcon width={14} height={14} />
            Add {descriptor.label}
          </button>
        )}

        {actionError && (
          <p role="alert" className="text-xs text-severity-critical">
            {actionError}
          </p>
        )}
      </div>
    </SectionCard>
  );
}

interface DataSourceRowProps {
  projectId: string;
  dataSource: DataSource;
  onEdit: () => void;
}

function DataSourceRow({ projectId, dataSource, onEdit }: DataSourceRowProps) {
  const { removeDataSource, updateDataSource, testConnection } = useProject();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [testResult, setTestResult] = useState<TestConnectionResult | null>(
    null
  );
  const [testing, setTesting] = useState(false);
  // Surfaces toggle/delete failures (incl. HTTP 429 rate limiting) on-theme.
  const [rowError, setRowError] = useState<string | null>(null);

  const hasSecret = dataSource.credential.hasSecret;

  const handleDelete = async () => {
    setBusy(true);
    setRowError(null);
    try {
      await removeDataSource(projectId, dataSource.id);
      // On success the row unmounts; nothing further to do.
    } catch (err) {
      setRowError(err instanceof Error ? err.message : "Failed to remove");
    } finally {
      setBusy(false);
      setConfirming(false);
    }
  };

  // Rebuilds the write payload from the existing (non-secret) config so a
  // toggle doesn't require the user to re-enter anything. clientSecret is
  // omitted → the server keeps the stored secret.
  const patch = useCallback(
    async (changes: Partial<Pick<DataSource, "isPrimary" | "enabled">>) => {
      const input: DataSourceInput = {
        type: dataSource.type,
        displayName: dataSource.displayName,
        isPrimary: changes.isPrimary ?? dataSource.isPrimary,
        enabled: changes.enabled ?? dataSource.enabled,
        config: { ...dataSource.config } as Record<string, string>,
        credential: {
          mode: dataSource.credential.mode,
          clientId: dataSource.credential.clientId,
          tenantId: dataSource.credential.tenantId,
        },
      };
      setBusy(true);
      setRowError(null);
      try {
        await updateDataSource(projectId, dataSource.id, input);
      } catch (err) {
        setRowError(err instanceof Error ? err.message : "Failed to update");
      } finally {
        setBusy(false);
      }
    },
    [dataSource, projectId, updateDataSource]
  );

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const result = await testConnection(projectId, dataSource.id);
      setTestResult(result);
    } catch (err) {
      setTestResult({
        ok: false,
        message: err instanceof Error ? err.message : "Test failed",
      });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="rounded-lg border border-border bg-surface p-2.5">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="truncate text-sm font-medium text-fg">
              {dataSource.displayName}
            </span>
            {dataSource.isPrimary && (
              <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-semibold text-primary-chip">
                primary
              </span>
            )}
            {!dataSource.enabled && (
              <span className="rounded bg-surface-2 px-1.5 py-0.5 text-[10px] font-semibold text-muted">
                disabled
              </span>
            )}
            {hasSecret && (
              <span className="rounded bg-severity-low/15 px-1.5 py-0.5 text-[10px] font-semibold text-severity-low">
                secret set ✓
              </span>
            )}
          </div>
          <p className="mt-0.5 text-[11px] text-muted">
            {dataSource.credential.mode === "service_principal"
              ? "Service principal"
              : "Managed identity"}
          </p>
          {hasSecret &&
            dataSource.credential.keyVaultName &&
            dataSource.credential.secretId && (
              <p
                className="mt-0.5 truncate text-[10px] text-muted"
                title={`${dataSource.credential.keyVaultName} · ${dataSource.credential.secretId}`}
              >
                {dataSource.credential.keyVaultName} ·{" "}
                {truncateSecretId(dataSource.credential.secretId)}
              </p>
            )}
        </div>

        {/* Row actions */}
        <div className="flex flex-none items-center gap-1">
          {!dataSource.isPrimary && (
            <button
              type="button"
              onClick={() => void patch({ isPrimary: true })}
              disabled={busy}
              aria-label="Set as primary"
              title="Set as primary"
              className="grid h-7 w-7 place-items-center rounded-md text-muted transition-colors hover:text-primary disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <StarIcon width={14} height={14} />
            </button>
          )}
          <button
            type="button"
            onClick={onEdit}
            aria-label={`Edit ${dataSource.displayName}`}
            title="Edit"
            className="grid h-7 w-7 place-items-center rounded-md text-muted transition-colors hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <EditIcon width={14} height={14} />
          </button>
          <button
            type="button"
            onClick={() => setConfirming(true)}
            aria-label={`Remove ${dataSource.displayName}`}
            title="Remove"
            className="grid h-7 w-7 place-items-center rounded-md text-muted transition-colors hover:text-severity-critical focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical"
          >
            <TrashIcon width={14} height={14} />
          </button>
        </div>
      </div>

      {/* Controls row */}
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-1.5 text-[11px] font-medium text-fg">
          <input
            type="checkbox"
            checked={dataSource.enabled}
            onChange={(e) => void patch({ enabled: e.target.checked })}
            disabled={busy}
            className="h-3.5 w-3.5 rounded border-border bg-surface-2 text-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
          Enabled
        </label>
        <button
          type="button"
          onClick={handleTest}
          disabled={testing}
          className="ml-auto rounded-md border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium text-fg transition-colors hover:border-primary/50 disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          {testing ? "Testing…" : "Test connection"}
        </button>
      </div>

      {/* Severity-tinted test result */}
      <AnimatePresence>
        {testResult && (
          <m.p
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            role="status"
            className={`mt-2 flex items-center gap-1.5 rounded-md px-2 py-1 text-[11px] font-medium ${
              testResult.ok
                ? "bg-severity-low/15 text-severity-low"
                : "bg-severity-critical/15 text-severity-critical"
            }`}
          >
            {testResult.ok && <CheckIcon width={12} height={12} />}
            {testResult.message ??
              (testResult.ok ? "Connection succeeded" : "Connection failed")}
          </m.p>
        )}
      </AnimatePresence>

      {/* Toggle/delete failure (incl. rate limiting) */}
      {rowError && (
        <p role="alert" className="mt-2 text-[11px] font-medium text-severity-critical">
          {rowError}
        </p>
      )}

      {/* Inline delete confirmation (LeftSidebar pattern) */}
      <AnimatePresence>
        {confirming && (
          <m.div
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 4 }}
            transition={{ duration: 0.15 }}
            className="mt-2 flex items-center gap-2"
          >
            <span className="flex-1 text-[11px] font-medium text-fg" role="status">
              Remove this data source?
            </span>
            <button
              type="button"
              onClick={() => setConfirming(false)}
              className="rounded-md border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium text-fg transition-colors hover:bg-surface focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleDelete}
              disabled={busy}
              autoFocus
              className="rounded-md border border-severity-critical/40 bg-severity-critical/15 px-2 py-1 text-[11px] font-semibold text-severity-critical transition-colors hover:bg-severity-critical/25 disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
            >
              Remove
            </button>
          </m.div>
        )}
      </AnimatePresence>
    </div>
  );
}
