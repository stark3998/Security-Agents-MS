// src/components/projects/ProjectSwitcher.tsx
//
// Header dropdown to switch the active project and jump into create/manage.
// Token-styled, keyboard-accessible (Escape + click-outside close, focus rings,
// role=menu / aria-haspopup / aria-expanded).

import { useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, m } from "motion/react";
import { useProject } from "../../context/ProjectProvider";
import {
  ChevronDownIcon,
  CheckIcon,
  PlusIcon,
  SettingsIcon,
  DatabaseIcon,
} from "../ui/icons";

interface Props {
  /** Open the config drawer for the given project (Manage / no-selection). */
  onManage: (projectId: string | null) => void;
  /** Open the drawer in "create a new project" mode. */
  onCreate: () => void;
}

export function ProjectSwitcher({ onManage, onCreate }: Props) {
  const { projects, selectedProjectId, selectedProject, loading, error, select } =
    useProject();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);

  const close = useCallback(() => setOpen(false), []);

  // Close on click-outside and on Escape.
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (!containerRef.current?.contains(e.target as Node)) close();
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        close();
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open, close]);

  const handleSelect = (id: string) => {
    select(id);
    close();
  };

  const label = loading
    ? "Loading…"
    : selectedProject?.name ?? "Select a project";

  return (
    <div ref={containerRef} className="relative">
      <m.button
        ref={buttonRef}
        type="button"
        onClick={() => setOpen((v) => !v)}
        whileTap={{ scale: 0.98 }}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Switch project"
        className="flex max-w-[220px] items-center gap-2 rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm font-medium text-fg transition-colors hover:border-primary/50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        <DatabaseIcon width={15} height={15} aria-hidden="true" />
        <span
          className={`truncate ${selectedProject ? "text-fg" : "text-muted"}`}
        >
          {label}
        </span>
        <ChevronDownIcon
          width={14}
          height={14}
          aria-hidden="true"
          className={`flex-none text-muted transition-transform ${
            open ? "rotate-180" : ""
          }`}
        />
      </m.button>

      <AnimatePresence>
        {open && (
          <m.div
            key="popover"
            initial={{ opacity: 0, y: -6, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -6, scale: 0.98 }}
            transition={{ duration: 0.15 }}
            className="absolute left-0 top-full z-30 mt-2 w-72 overflow-hidden rounded-xl border border-border bg-surface shadow-lg"
          >
            {error && (
              <p
                role="alert"
                className="border-b border-border px-3 py-2 text-[11px] font-medium text-severity-critical"
              >
                {error}
              </p>
            )}

            <div role="menu" aria-label="Projects">
            <div className="max-h-64 overflow-y-auto p-1.5">
              {projects.length === 0 ? (
                <p className="px-3 py-6 text-center text-xs italic text-muted">
                  Create your first project.
                </p>
              ) : (
                projects.map((p) => {
                  const isSelected = p.id === selectedProjectId;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      role="menuitemradio"
                      aria-checked={isSelected}
                      onClick={() => handleSelect(p.id)}
                      className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-fg transition-colors hover:bg-surface-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                    >
                      <span className="grid h-4 w-4 flex-none place-items-center text-primary">
                        {isSelected && (
                          <CheckIcon width={14} height={14} aria-hidden="true" />
                        )}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-medium">
                          {p.name}
                        </span>
                        {p.description && (
                          <span className="block truncate text-[11px] text-muted">
                            {p.description}
                          </span>
                        )}
                      </span>
                    </button>
                  );
                })
              )}
            </div>

            <div className="border-t border-border p-1.5">
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  close();
                  onCreate();
                }}
                className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium text-fg transition-colors hover:bg-surface-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                <PlusIcon width={15} height={15} aria-hidden="true" />
                New project
              </button>
              <button
                type="button"
                role="menuitem"
                disabled={!selectedProjectId}
                onClick={() => {
                  close();
                  onManage(selectedProjectId);
                }}
                className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium text-fg transition-colors hover:bg-surface-2 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                <SettingsIcon width={15} height={15} aria-hidden="true" />
                Manage
              </button>
            </div>
            </div>
          </m.div>
        )}
      </AnimatePresence>
    </div>
  );
}
