// src/components/ui/ErrorToast.tsx

import { useEffect, useRef } from "react";
import { m } from "motion/react";
import { AlertIcon, CloseIcon, CopyIcon } from "./icons";

export interface ErrorToastProps {
  id: string;
  message: string;
  /** Short label displayed as a badge, e.g. "NetworkError" or "500". */
  errorType?: string;
  /** Backend correlation ID — click to copy. */
  correlationId?: string;
  onDismiss: (id: string) => void;
}

const AUTO_DISMISS_MS = 8_000;

/**
 * A self-dismissing error notification toast.
 *
 * Auto-dismisses after 8 seconds. Clicking the correlation ID chip copies it
 * to the clipboard. Rendered by `ErrorProvider` in a fixed top-right stack.
 */
export function ErrorToast({
  id,
  message,
  errorType,
  correlationId,
  onDismiss,
}: ErrorToastProps) {
  // Keep the dismiss callback in a ref so the timeout closure always calls the
  // latest version without being listed as a timeout dependency.
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  useEffect(() => {
    const timer = setTimeout(() => onDismissRef.current(id), AUTO_DISMISS_MS);
    return () => clearTimeout(timer);
  }, [id]);

  const copyCorrelationId = async () => {
    if (!correlationId) return;
    try {
      await navigator.clipboard.writeText(correlationId);
    } catch {
      // Clipboard API unavailable in some browser contexts — fail silently.
    }
  };

  return (
    <m.div
      role="alert"
      aria-live="assertive"
      aria-atomic="true"
      initial={{ opacity: 0, x: 32, scale: 0.96 }}
      animate={{ opacity: 1, x: 0, scale: 1 }}
      exit={{ opacity: 0, x: 32, scale: 0.96 }}
      transition={{ duration: 0.2, ease: "easeOut" }}
      className="flex w-80 max-w-full items-start gap-3 rounded-xl border border-severity-critical/30 bg-surface p-3.5 shadow-lg ring-1 ring-severity-critical/10"
    >
      {/* Alert icon */}
      <div
        className="mt-0.5 grid h-7 w-7 flex-shrink-0 place-items-center rounded-full bg-severity-critical/15 text-severity-critical"
        aria-hidden="true"
      >
        <AlertIcon width={14} height={14} />
      </div>

      {/* Content */}
      <div className="min-w-0 flex-1 space-y-1.5">
        {/* Error type badge */}
        {errorType && (
          <span className="inline-block rounded-full border border-severity-critical/25 bg-severity-critical/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-severity-critical">
            {errorType}
          </span>
        )}

        {/* Message */}
        <p className="text-[13px] leading-snug text-fg">{message}</p>

        {/* Correlation ID chip — click to copy */}
        {correlationId && (
          <button
            type="button"
            onClick={() => void copyCorrelationId()}
            title="Click to copy correlation ID"
            className="inline-flex max-w-full cursor-pointer items-center gap-1 truncate rounded border border-border bg-surface-2 px-2 py-0.5 font-mono text-[10px] text-muted transition-colors hover:border-primary/40 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <CopyIcon width={10} height={10} aria-hidden="true" />
            <span className="truncate">{correlationId}</span>
          </button>
        )}
      </div>

      {/* Dismiss button */}
      <button
        type="button"
        onClick={() => onDismiss(id)}
        aria-label="Dismiss error notification"
        className="mt-0.5 flex-shrink-0 rounded p-0.5 text-muted transition-colors hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        <CloseIcon width={14} height={14} />
      </button>
    </m.div>
  );
}
