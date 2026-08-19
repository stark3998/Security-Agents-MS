// src/context/ErrorContext.tsx

import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { AnimatePresence } from "motion/react";
import { ErrorToast } from "../components/ui/ErrorToast";

interface ToastEntry {
  id: string;
  message: string;
  errorType?: string;
  correlationId?: string;
}

interface ErrorContextValue {
  /**
   * Pushes a new error toast into the global stack.
   * Returns the generated toast id (useful for programmatic dismissal).
   */
  addError: (message: string, errorType?: string, correlationId?: string) => string;
  /** Removes a toast by id. Also called automatically on auto-expire and dismiss. */
  removeError: (id: string) => void;
}

const ErrorContext = createContext<ErrorContextValue | null>(null);

/**
 * Global error notification provider.
 *
 * Renders a fixed, non-interactive-backdrop toast stack in the top-right
 * corner. Multiple toasts stack vertically. Each toast auto-dismisses after
 * 8 seconds.
 *
 * Must be placed inside `<LazyMotion>` so that `m.*` components inside
 * `ErrorToast` resolve to the loaded feature set.
 *
 * @example
 * // In App.tsx, inside LazyMotion:
 * <ErrorProvider>
 *   <AppShell />
 * </ErrorProvider>
 */
export function ErrorProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastEntry[]>([]);
  const counterRef = useRef(0);

  const removeError = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addError = useCallback(
    (message: string, errorType?: string, correlationId?: string): string => {
      const id = `toast-${++counterRef.current}`;
      setToasts((prev) => [...prev, { id, message, errorType, correlationId }]);
      return id;
    },
    []
  );

  const value = useMemo<ErrorContextValue>(
    () => ({ addError, removeError }),
    [addError, removeError]
  );

  return (
    <ErrorContext.Provider value={value}>
      {children}
      {/* Fixed toast stack — top-right, stacks downward. The outer div is
          pointer-events-none so it doesn't block clicks on the underlying UI;
          each toast re-enables pointer-events via pointer-events-auto. */}
      <div
        aria-label="Error notifications"
        className="pointer-events-none fixed right-4 top-4 z-50 flex flex-col items-end gap-3"
      >
        <AnimatePresence initial={false}>
          {toasts.map((toast) => (
            <div key={toast.id} className="pointer-events-auto">
              <ErrorToast
                id={toast.id}
                message={toast.message}
                errorType={toast.errorType}
                correlationId={toast.correlationId}
                onDismiss={removeError}
              />
            </div>
          ))}
        </AnimatePresence>
      </div>
    </ErrorContext.Provider>
  );
}

/**
 * Access global error toast actions from any descendant of `<ErrorProvider>`.
 *
 * @example
 * const { addError } = useErrorToast();
 * addError("Request failed", "NetworkError", correlationId);
 */
export function useErrorToast(): ErrorContextValue {
  const ctx = useContext(ErrorContext);
  if (!ctx) throw new Error("useErrorToast must be used within an ErrorProvider");
  return ctx;
}
