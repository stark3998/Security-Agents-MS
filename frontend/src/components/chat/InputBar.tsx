// src/components/chat/InputBar.tsx

import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { m } from "motion/react";
import { SendIcon } from "../ui/icons";

interface Props {
  onSend: (msg: string) => void;
  disabled: boolean;
  /** When true, no project is selected: input is blocked with a prompt to pick one. */
  noProject?: boolean;
}

const MAX_TEXTAREA_HEIGHT = 160;

export function InputBar({ onSend, disabled, noProject = false }: Props) {
  const [value, setValue] = useState("");
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const inputDisabled = disabled || noProject;

  // Auto-grow the textarea to fit content, capped at MAX_TEXTAREA_HEIGHT.
  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, MAX_TEXTAREA_HEIGHT)}px`;
  }, [value]);

  const handleSend = () => {
    if (!value.trim() || inputDisabled) return;
    onSend(value.trim());
    setValue("");
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const canSend = !inputDisabled && value.trim().length > 0;

  const placeholder = noProject
    ? "Select or create a project to start"
    : disabled
      ? "Agent is working…"
      : "Ask the SecOps fleet a question…";

  return (
    <div className="border-t border-border bg-canvas px-4 py-3">
      <div className="mx-auto max-w-3xl">
        <div className="flex items-end gap-2 rounded-2xl border border-border bg-surface p-2 shadow-sm transition-shadow focus-within:border-primary/50 focus-within:shadow-glow">
          <textarea
            ref={textareaRef}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={placeholder}
            disabled={inputDisabled}
            rows={1}
            aria-label="Chat message input"
            className="flex-1 resize-none bg-transparent px-2 py-1.5 text-sm text-fg placeholder:text-muted focus:outline-none disabled:cursor-not-allowed disabled:opacity-60"
          />
          <m.button
            onClick={handleSend}
            disabled={!canSend}
            aria-label="Send message"
            whileHover={canSend ? { y: -1 } : undefined}
            whileTap={canSend ? { scale: 0.92 } : undefined}
            className="grid h-9 w-9 flex-shrink-0 place-items-center rounded-xl bg-primary text-primary-fg transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
          >
            <SendIcon width={16} height={16} />
          </m.button>
        </div>
        <p className="mt-1.5 select-none px-2 text-[11px] text-muted">
          <kbd className="font-sans font-medium text-fg/70">Enter</kbd> to send ·{" "}
          <kbd className="font-sans font-medium text-fg/70">Shift+Enter</kbd> for a new
          line
        </p>
      </div>
    </div>
  );
}
