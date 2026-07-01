// src/components/tracker/ActiveTracker.tsx

import { memo, useState } from "react";
import { AnimatePresence, m } from "motion/react";
import type { TrackedItem } from "../../types/events";
import { PinIcon, CloseIcon } from "../ui/icons";

interface Props {
  pins: TrackedItem[];
  onAdd: (type: TrackedItem["type"], value: string) => void;
  onRemove: (id: string) => void;
  onInvestigate: (msg: string) => void;
}

const TYPES: TrackedItem["type"][] = [
  "Alert",
  "Case",
  "IP",
  "Model",
  "Agent",
  "Prompt-Hash",
  "Session",
  "User",
];

// Token-based color chip per artifact type.
const typeChip: Record<TrackedItem["type"], string> = {
  Alert: "bg-severity-critical/15 text-severity-critical",
  Case: "bg-severity-info/15 text-severity-info",
  IP: "bg-accent/15 text-accent",
  Model: "bg-severity-high/15 text-severity-high",
  Agent: "bg-primary/15 text-primary-chip",
  "Prompt-Hash": "bg-severity-medium/15 text-severity-medium",
  Session: "bg-severity-low/15 text-severity-low",
  User: "bg-surface-2 text-muted",
};

function ActiveTrackerImpl({ pins, onAdd, onRemove, onInvestigate }: Props) {
  const [type, setType] = useState<TrackedItem["type"]>("Alert");
  const [value, setValue] = useState("");

  const handleAdd = () => {
    if (!value.trim()) return;
    onAdd(type, value.trim());
    setValue("");
  };

  const fieldClass =
    "w-full mt-1 rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-sm text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary";

  return (
    <div className="flex h-full flex-col p-3">
      <header className="mb-3 flex items-center gap-2">
        <span
          className="grid h-6 w-6 place-items-center rounded-md bg-surface-2 text-muted"
          aria-hidden="true"
        >
          <PinIcon width={14} height={14} />
        </span>
        <h3 className="text-xs font-semibold uppercase tracking-wide text-fg">
          Active Tracker
        </h3>
      </header>

      <div className="mb-4 space-y-2 rounded-xl border border-border bg-surface p-3 shadow-sm">
        <div>
          <label htmlFor="tracker-type" className="text-[11px] font-medium text-muted">
            Artifact Type
          </label>
          <select
            id="tracker-type"
            value={type}
            onChange={(e) => setType(e.target.value as TrackedItem["type"])}
            className={fieldClass}
          >
            {TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="tracker-value" className="text-[11px] font-medium text-muted">
            ID / Value
          </label>
          <input
            id="tracker-value"
            type="text"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Enter ID or value"
            className={`${fieldClass} placeholder:text-muted`}
            onKeyDown={(e) => e.key === "Enter" && handleAdd()}
          />
        </div>
        <m.button
          onClick={handleAdd}
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.98 }}
          className="w-full rounded-lg bg-primary py-1.5 text-sm font-medium text-primary-fg transition-opacity hover:opacity-90 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
        >
          Add to Tracker
        </m.button>
      </div>

      <div className="flex-1 space-y-2 overflow-y-auto">
        <AnimatePresence initial={false}>
          {pins.map((pin) => (
            <m.div
              key={pin.id}
              layout
              initial={{ opacity: 0, y: -8, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, x: 12, scale: 0.9 }}
              transition={{ type: "spring", stiffness: 500, damping: 34, mass: 0.6 }}
              role="button"
              tabIndex={0}
              className="group flex cursor-pointer items-center justify-between rounded-lg border border-border bg-surface px-2.5 py-2 shadow-sm transition-colors hover:border-primary/40 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              onClick={() =>
                onInvestigate(`Investigate ${pin.type.toLowerCase()}: ${pin.value}`)
              }
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onInvestigate(`Investigate ${pin.type.toLowerCase()}: ${pin.value}`);
                }
              }}
            >
              <div className="min-w-0">
                <span
                  className={`inline-block rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${typeChip[pin.type]}`}
                >
                  {pin.type}
                </span>
                <p className="mt-1 max-w-[150px] truncate font-mono text-xs text-fg">
                  {pin.value}
                </p>
              </div>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onRemove(pin.id);
                }}
                aria-label={`Remove ${pin.type} ${pin.value}`}
                className="ml-2 grid h-6 w-6 flex-none place-items-center rounded-md text-muted opacity-0 transition-opacity hover:text-severity-critical focus:opacity-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical group-hover:opacity-100"
              >
                <CloseIcon width={13} height={13} />
              </button>
            </m.div>
          ))}
        </AnimatePresence>
        {pins.length === 0 && (
          <p className="mt-4 text-center text-[11px] italic text-muted">No items tracked</p>
        )}
      </div>
    </div>
  );
}

/** Memoized so streamed chat tokens don't re-render the tracker. */
export const ActiveTracker = memo(ActiveTrackerImpl);
