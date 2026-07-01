// src/components/chat/ThinkingIndicator.tsx

import { m } from "motion/react";
import { ShieldIcon } from "../ui/icons";

/**
 * Shown after a message is sent and before the first assistant token arrives —
 * improves perceived latency. Three softly pulsing dots inside an assistant bubble.
 */
export function ThinkingIndicator() {
  return (
    <m.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -4 }}
      transition={{ duration: 0.2 }}
      className="flex flex-row gap-3"
      aria-live="polite"
      aria-label="Agent is thinking"
    >
      <div
        className="grid h-8 w-8 flex-shrink-0 place-items-center rounded-full bg-primary/15 text-primary ring-1 ring-primary/25"
        aria-hidden="true"
      >
        <ShieldIcon width={16} height={16} />
      </div>
      <div className="flex items-center gap-1.5 rounded-2xl rounded-tl-sm border border-border bg-surface px-4 py-3.5">
        {[0, 1, 2].map((i) => (
          <m.span
            key={i}
            className="h-2 w-2 rounded-full bg-muted"
            animate={{ opacity: [0.3, 1, 0.3], y: [0, -3, 0] }}
            transition={{
              duration: 0.9,
              repeat: Infinity,
              delay: i * 0.15,
              ease: "easeInOut",
            }}
          />
        ))}
      </div>
    </m.div>
  );
}
