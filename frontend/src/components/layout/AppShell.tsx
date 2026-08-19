// src/components/layout/AppShell.tsx

import { useState } from "react";
import { m } from "motion/react";
import { LeftSidebar } from "./LeftSidebar";
import { RightPanel } from "./RightPanel";
import { ThemeToggle } from "./ThemeToggle";
import { ChatPanel } from "../chat/ChatPanel";
import { DocsPage } from "../docs/DocsPage";
import { ProfilePage } from "../profile/ProfilePage";
import { ProjectSwitcher } from "../projects/ProjectSwitcher";
import { ProjectDrawer, type DrawerMode } from "../projects/ProjectDrawer";
import { BookIcon, RocketIcon, ShieldIcon, TargetIcon, UserIcon } from "../ui/icons";
import { ThreatHuntPanel } from "../ThreatHuntPanel";
import { useSSE } from "../../hooks/useSSE";
import { useTracker } from "../../hooks/useTracker";
import { useProject } from "../../context/ProjectProvider";

type View = "chat" | "docs" | "profile" | "hunt";

export function AppShell() {
  const { messages, workflowTrace, isStreaming, error, sendMessage, clearChat, retry } =
    useSSE();
  const tracker = useTracker();
  const { selectedProjectId } = useProject();
  const noProject = !selectedProjectId;

  const [view, setView] = useState<View>(() =>
    new URLSearchParams(window.location.search).has("doc") ? "docs" : "chat",
  );

  const toggleView = () =>
    setView((v) => {
      const next: View = v === "docs" ? "chat" : "docs";
      if (next === "chat") window.history.replaceState(null, "", window.location.pathname);
      return next;
    });

  const toggleProfile = () => setView((v) => (v === "profile" ? "chat" : "profile"));
  const toggleHunt = () => setView((v) => (v === "hunt" ? "chat" : "hunt"));

  // Config drawer state: closed, creating, or managing a specific project.
  const [drawer, setDrawer] = useState<{
    open: boolean;
    mode: DrawerMode;
    projectId: string | null;
  }>({ open: false, mode: "create", projectId: null });

  const openCreate = () =>
    setDrawer({ open: true, mode: "create", projectId: null });
  const openManage = (projectId: string | null) =>
    setDrawer({ open: true, mode: "manage", projectId });
  const closeDrawer = () => setDrawer((d) => ({ ...d, open: false }));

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

        {/* Project switcher */}
        <div className="ml-1">
          <ProjectSwitcher onManage={openManage} onCreate={openCreate} />
        </div>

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
          <m.button
            type="button"
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.96 }}
            onClick={() => toggleView()}
            aria-pressed={view === "docs"}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              view === "docs"
                ? "border-primary/50 bg-primary/12 text-primary-chip"
                : "border-border bg-surface-2 text-muted hover:border-primary/50 hover:text-fg"
            }`}
          >
            <BookIcon width={15} height={15} />
            {view === "docs" ? "Back to app" : "Docs"}
          </m.button>
          <m.button
            type="button"
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.96 }}
            onClick={() => toggleProfile()}
            aria-pressed={view === "profile"}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              view === "profile"
                ? "border-primary/50 bg-primary/12 text-primary-chip"
                : "border-border bg-surface-2 text-muted hover:border-primary/50 hover:text-fg"
            }`}
          >
            <UserIcon width={15} height={15} />
            {view === "profile" ? "Back to app" : "Profile"}
          </m.button>
          <m.button
            type="button"
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.96 }}
            onClick={toggleHunt}
            aria-pressed={view === "hunt"}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              view === "hunt"
                ? "border-primary/50 bg-primary/12 text-primary-chip"
                : "border-border bg-surface-2 text-muted hover:border-primary/50 hover:text-fg"
            }`}
          >
            <TargetIcon width={15} height={15} />
            {view === "hunt" ? "Back to app" : "Threat Hunt"}
          </m.button>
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
      {view === "hunt" ? (
        <div className="flex w-full flex-1 overflow-hidden">
          <ThreatHuntPanel />
        </div>
      ) : view === "docs" ? (
        <div className="flex w-full flex-1 overflow-hidden">
          <DocsPage />
        </div>
      ) : view === "profile" ? (
        <div className="flex w-full flex-1 overflow-y-auto">
          <ProfilePage />
        </div>
      ) : (
        <div className="flex w-full flex-1 overflow-hidden">
          <LeftSidebar
            workflowTrace={workflowTrace}
            onSendMessage={sendMessage}
            onClear={clearChat}
            isStreaming={isStreaming}
            noProject={noProject}
          />
          <main className="min-w-0 flex-1 overflow-hidden">
            <ChatPanel
              messages={messages}
              isStreaming={isStreaming}
              error={error}
              onSendMessage={sendMessage}
              onRetry={retry}
              noProject={noProject}
              onCreateProject={openCreate}
              onOpenDocs={() => setView("docs")}
            />
          </main>
          <RightPanel tracker={tracker} onInvestigate={sendMessage} />
        </div>
      )}

      {/* Project configuration drawer */}
      <ProjectDrawer
        open={drawer.open}
        mode={drawer.mode}
        projectId={drawer.projectId}
        onClose={closeDrawer}
      />
    </div>
  );
}
