// src/components/layout/AppShell.tsx

import { m } from "motion/react";
import { LeftSidebar } from "./LeftSidebar";
import { RightPanel } from "./RightPanel";
import { ThemeToggle } from "./ThemeToggle";
import { ChatPanel } from "../chat/ChatPanel";
import { RocketIcon, ShieldIcon } from "../ui/icons";
import { useSSE } from "../../hooks/useSSE";
import { useTracker } from "../../hooks/useTracker";

export function AppShell() {
  const { messages, workflowTrace, isStreaming, error, sendMessage, clearChat, retry } =
    useSSE();
  const tracker = useTracker();

  return (
    <div className="flex h-screen flex-col bg-canvas font-sans text-fg">
      {/* Sticky glassy header */}
      <header className="sticky top-0 z-20 flex h-14 flex-none items-center gap-3 border-b border-border bg-surface/70 px-5 shadow-sm backdrop-blur-md">
        <div className="grid h-8 w-8 place-items-center rounded-lg bg-primary/15 text-primary ring-1 ring-primary/25">
          <ShieldIcon width={18} height={18} />
        </div>
        <span className="text-base font-semibold tracking-tight text-fg">
          SecOps{" "}
          <span className="text-muted">Fleet</span>
        </span>

        {/* Live status pill */}
        <span className="ml-1 hidden items-center gap-1.5 rounded-full border border-severity-low/30 bg-severity-low/10 px-2.5 py-1 text-xs font-medium text-severity-low sm:inline-flex">
          <span className="relative flex h-2 w-2">
            <m.span
              className="absolute inline-flex h-full w-full rounded-full bg-severity-low"
              animate={{ opacity: [0.6, 0, 0.6], scale: [1, 2.2, 1] }}
              transition={{ duration: 1.8, repeat: Infinity, ease: "easeOut" }}
            />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-severity-low" />
          </span>
          Live
        </span>

        <div className="ml-auto flex items-center gap-2">
          <ThemeToggle />
          <m.button
            type="button"
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.96 }}
            aria-label="Deploy"
            className="flex items-center gap-1.5 rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm font-medium text-muted transition-colors hover:border-primary/50 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <RocketIcon width={15} height={15} />
            Deploy
          </m.button>
        </div>
      </header>

      {/* Body */}
      <div className="flex w-full flex-1 overflow-hidden">
        <LeftSidebar
          workflowTrace={workflowTrace}
          onSendMessage={sendMessage}
          onClear={clearChat}
          isStreaming={isStreaming}
        />
        <main className="min-w-0 flex-1 overflow-hidden">
          <ChatPanel
            messages={messages}
            isStreaming={isStreaming}
            error={error}
            onSendMessage={sendMessage}
            onRetry={retry}
          />
        </main>
        <RightPanel tracker={tracker} onInvestigate={sendMessage} />
      </div>
    </div>
  );
}
