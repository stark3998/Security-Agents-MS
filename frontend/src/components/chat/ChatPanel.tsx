// src/components/chat/ChatPanel.tsx

import { useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, m } from "motion/react";
import { MessageBubble } from "./MessageBubble";
import { InputBar } from "./InputBar";
import { ThinkingIndicator } from "./ThinkingIndicator";
import { AlertIcon, ArrowDownIcon, BookIcon, PlusIcon, RetryIcon, ShieldIcon } from "../ui/icons";
import type { Message } from "../../types/events";

interface Props {
  messages: Message[];
  isStreaming: boolean;
  /** Non-null when the last stream failed; shown as a retryable error bubble. */
  error?: string | null;
  onSendMessage: (msg: string) => void;
  onRetry?: () => void;
  /** True when no project is selected — blocks input and surfaces a CTA. */
  noProject?: boolean;
  /** Opens the drawer in create mode from the welcome hero CTA. */
  onCreateProject?: () => void;
  /** Opens the in-app documentation page from the welcome hero. */
  onOpenDocs?: () => void;
}

const TRY_PROMPTS = [
  "Correlate all signals for the last hour and hunt AI threats",
  "Hunt prompt injection attempts in GenAI traffic for the last hour",
  "Hunt AI cost and rate-limit abuse in the last hour",
];

/** Distance from the bottom (px) within which we consider the view "stuck" to bottom. */
const STICK_THRESHOLD = 80;

export function ChatPanel({
  messages,
  isStreaming,
  error,
  onSendMessage,
  onRetry,
  noProject = false,
  onCreateProject,
  onOpenDocs,
}: Props) {
  const scrollRef = useRef<HTMLElement>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const rafRef = useRef<number | null>(null);
  const isAtBottomRef = useRef(true);
  const [showJump, setShowJump] = useState(false);

  const scrollToBottom = useCallback((smooth: boolean) => {
    if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      bottomRef.current?.scrollIntoView({
        behavior: smooth ? "smooth" : "auto",
        block: "end",
      });
    });
  }, []);

  // Track whether the user has scrolled away from the bottom.
  const handleScroll = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const atBottom = distance <= STICK_THRESHOLD;
    isAtBottomRef.current = atBottom;
    setShowJump(!atBottom && el.scrollHeight > el.clientHeight);
  }, []);

  // New message (count change): scroll down unless the user has scrolled up.
  const messageCount = messages.length;
  useEffect(() => {
    if (messageCount === 0) return;
    if (isAtBottomRef.current) scrollToBottom(false);
  }, [messageCount, scrollToBottom]);

  // During streaming, stick to bottom as content grows — but only if not detached.
  const lastContent = messages[messages.length - 1]?.content;
  useEffect(() => {
    if (isStreaming && isAtBottomRef.current) scrollToBottom(false);
  }, [lastContent, isStreaming, scrollToBottom]);

  // Scroll a newly surfaced error into view (unless the user scrolled away).
  useEffect(() => {
    if (error && isAtBottomRef.current) scrollToBottom(false);
  }, [error, scrollToBottom]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  const jumpToLatest = () => {
    isAtBottomRef.current = true;
    setShowJump(false);
    scrollToBottom(true);
  };

  const lastMsg = messages[messages.length - 1];
  // Assistant hasn't produced its first token yet — show the thinking indicator.
  const showThinking = isStreaming && (!lastMsg || lastMsg.role === "user");

  return (
    <div className="relative flex h-full flex-col bg-canvas">
      <main
        ref={scrollRef}
        onScroll={handleScroll}
        className="flex-1 overflow-y-auto px-8 py-6"
      >
        {messages.length === 0 ? (
          <WelcomeHero
            onSendMessage={onSendMessage}
            isStreaming={isStreaming}
            noProject={noProject}
            onCreateProject={onCreateProject}
            onOpenDocs={onOpenDocs}
          />
        ) : (
          <div className="mx-auto flex max-w-3xl flex-col gap-5">
            <AnimatePresence initial={false}>
              {messages.map((msg, i) => (
                <MessageBubble
                  key={msg.id}
                  message={msg}
                  streaming={
                    isStreaming &&
                    i === messages.length - 1 &&
                    msg.role === "assistant"
                  }
                />
              ))}
            </AnimatePresence>
            <AnimatePresence>{showThinking && <ThinkingIndicator />}</AnimatePresence>
            <AnimatePresence>
              {error && <ErrorBubble message={error} onRetry={onRetry} />}
            </AnimatePresence>
            <div ref={bottomRef} />
          </div>
        )}
      </main>

      <AnimatePresence>
        {showJump && (
          <m.button
            type="button"
            onClick={jumpToLatest}
            initial={{ opacity: 0, y: 8, scale: 0.9 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8, scale: 0.9 }}
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.94 }}
            aria-label="Jump to latest message"
            className="absolute bottom-28 left-1/2 z-10 flex -translate-x-1/2 items-center gap-1.5 rounded-full border border-border bg-surface/90 px-3 py-1.5 text-xs font-medium text-fg shadow-lg backdrop-blur focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <ArrowDownIcon width={14} height={14} />
            Jump to latest
          </m.button>
        )}
      </AnimatePresence>

      <InputBar
        onSend={onSendMessage}
        disabled={isStreaming}
        noProject={noProject}
      />
    </div>
  );
}

interface ErrorBubbleProps {
  message: string;
  onRetry?: () => void;
}

function ErrorBubble({ message, onRetry }: ErrorBubbleProps) {
  return (
    <m.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -4 }}
      transition={{ duration: 0.2 }}
      className="flex flex-row gap-3"
      role="alert"
      aria-live="assertive"
    >
      <div
        className="grid h-8 w-8 flex-shrink-0 place-items-center rounded-full bg-severity-critical/15 text-severity-critical ring-1 ring-severity-critical/25"
        aria-hidden="true"
      >
        <AlertIcon width={16} height={16} />
      </div>
      <div className="max-w-[80%] rounded-2xl rounded-tl-sm border border-severity-critical/30 bg-severity-critical/5 px-4 py-3 text-sm text-fg">
        <p className="leading-relaxed">{message}</p>
        {onRetry && (
          <m.button
            type="button"
            onClick={onRetry}
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.96 }}
            className="mt-2 inline-flex items-center gap-1.5 rounded-lg border border-severity-critical/30 bg-surface px-2.5 py-1 text-xs font-medium text-severity-critical transition-colors hover:bg-severity-critical/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
          >
            <RetryIcon width={13} height={13} />
            Retry
          </m.button>
        )}
      </div>
    </m.div>
  );
}

interface HeroProps {
  onSendMessage: (msg: string) => void;
  isStreaming: boolean;
  noProject: boolean;
  onCreateProject?: () => void;
  onOpenDocs?: () => void;
}

function WelcomeHero({
  onSendMessage,
  isStreaming,
  noProject,
  onCreateProject,
  onOpenDocs,
}: HeroProps) {
  return (
    <div className="flex h-full flex-col items-center justify-center text-center">
      <m.div
        initial={{ opacity: 0, y: 16, scale: 0.97 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.4, ease: "easeOut" }}
        className="relative max-w-xl"
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -inset-x-24 -top-24 -z-10 h-64 bg-[radial-gradient(closest-side,rgb(var(--c-primary)/0.18),transparent)] blur-2xl"
        />
        <div className="mx-auto mb-5 grid h-14 w-14 place-items-center rounded-2xl bg-primary/15 text-primary shadow-glow ring-1 ring-primary/25">
          <ShieldIcon width={28} height={28} />
        </div>
        <h1 className="mb-3 bg-gradient-to-b from-fg to-fg/70 bg-clip-text text-3xl font-bold text-transparent">
          SecOps Multi-Agent Fleet
        </h1>
        <p className="mx-auto max-w-lg text-sm leading-relaxed text-muted">
          Ask me to hunt for threats across Entra ID, Azure Diagnostics, GenAI
          telemetry, and Defender — I correlate multiple signals and run AI-runtime
          threat detection (prompt injection, jailbreak, AI cost abuse, malicious
          models), tagged to MITRE ATLAS &amp; OWASP LLM.
        </p>
        {noProject ? (
          <div className="mx-auto mt-6 flex flex-col items-center gap-2">
            <m.button
              type="button"
              onClick={onCreateProject}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.15, duration: 0.25 }}
              whileHover={{ y: -2 }}
              whileTap={{ scale: 0.96 }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-4 py-2 text-sm font-semibold text-primary-fg transition-opacity hover:opacity-90 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
            >
              <PlusIcon width={16} height={16} />
              Create a project
            </m.button>
            <p className="text-xs text-muted">
              Select or create a project to run the fleet.
            </p>
          </div>
        ) : (
          <div className="mx-auto mt-6 flex max-w-lg flex-wrap justify-center gap-2">
            {TRY_PROMPTS.map((prompt, i) => (
              <m.button
                key={prompt}
                onClick={() => onSendMessage(prompt)}
                disabled={isStreaming}
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.15 + i * 0.08, duration: 0.25 }}
                whileHover={{ y: -2 }}
                whileTap={{ scale: 0.96 }}
                className="rounded-full border border-border bg-surface px-3 py-1.5 text-xs font-medium text-fg transition-colors hover:border-primary/50 hover:bg-primary/5 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                {prompt}
              </m.button>
            ))}
          </div>
        )}
        {onOpenDocs && (
          <m.button
            type="button"
            onClick={onOpenDocs}
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ delay: 0.4, duration: 0.3 }}
            className="mx-auto mt-6 inline-flex items-center gap-1.5 text-xs font-medium text-muted transition-colors hover:text-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-canvas rounded"
          >
            <BookIcon width={14} height={14} />
            New here? Read the docs &rarr;
          </m.button>
        )}
      </m.div>
    </div>
  );
}
