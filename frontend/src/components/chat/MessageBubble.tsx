// src/components/chat/MessageBubble.tsx

import { memo } from "react";
import { m } from "motion/react";
import type { Message } from "../../types/events";
import { Markdown } from "./Markdown";
import { ShieldIcon } from "../ui/icons";

interface Props {
  message: Message;
  /** True when this is the last message AND the assistant is still streaming. */
  streaming?: boolean;
}

function MessageBubbleImpl({ message, streaming = false }: Props) {
  const isUser = message.role === "user";

  return (
    <m.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ type: "spring", stiffness: 500, damping: 34, mass: 0.6 }}
      className={`flex gap-3 ${isUser ? "flex-row-reverse" : "flex-row"}`}
    >
      <div
        className={`grid h-8 w-8 flex-shrink-0 place-items-center rounded-full text-xs font-semibold ${
          isUser
            ? "bg-surface-2 text-muted"
            : "bg-primary/15 text-primary ring-1 ring-primary/25"
        }`}
        aria-hidden="true"
      >
        {isUser ? "You" : <ShieldIcon width={16} height={16} />}
      </div>
      <div
        className={`max-w-[80%] rounded-2xl px-4 py-3 text-sm shadow-sm ${
          isUser
            ? "rounded-tr-sm bg-primary text-primary-fg"
            : "rounded-tl-sm border border-border bg-surface text-fg"
        }`}
      >
        {isUser ? (
          <p className="whitespace-pre-wrap leading-relaxed">{message.content}</p>
        ) : (
          <div className="text-fg">
            <Markdown content={message.content} />
            {streaming && (
              <span
                aria-hidden="true"
                className="ml-0.5 inline-block h-4 w-[2px] translate-y-0.5 animate-caret-blink rounded-full bg-primary align-middle"
              />
            )}
          </div>
        )}
      </div>
    </m.div>
  );
}

/**
 * Memoized so completed bubbles don't re-render on every streamed token — only
 * the active streaming bubble (whose `content`/`streaming` change) re-renders.
 *
 * Usage:
 *   <MessageBubble message={msg} streaming={isLast && isStreaming} />
 */
export const MessageBubble = memo(MessageBubbleImpl);
