// src/components/layout/AppShell.tsx

import { LeftSidebar } from "./LeftSidebar";
import { RightPanel } from "./RightPanel";
import { ChatPanel } from "../chat/ChatPanel";
import { useSSE } from "../../hooks/useSSE";
import { useTracker } from "../../hooks/useTracker";

export function AppShell() {
  const { messages, workflowTrace, isStreaming, sendMessage, clearChat } = useSSE();
  const tracker = useTracker();

  return (
    <div className="flex h-screen bg-white font-sans">
      {/* Header */}
      <div className="fixed top-0 left-0 right-0 h-12 bg-white border-b border-gray-200 flex items-center px-6 z-10">
        <span className="font-bold text-xl text-black">SecOps Multi-Agent Fleet</span>
        <div className="ml-auto">
          <button
            className="text-sm text-gray-500 hover:text-black px-3 py-1 border border-gray-300 rounded focus:outline-none focus:ring-2 focus:ring-blue-500"
            aria-label="Deploy"
          >
            Deploy
          </button>
        </div>
      </div>

      {/* Body (below fixed header) */}
      <div className="flex w-full pt-12 overflow-hidden h-full">
        <LeftSidebar
          workflowTrace={workflowTrace}
          onSendMessage={sendMessage}
          onClear={clearChat}
          isStreaming={isStreaming}
        />
        <main className="flex-1 overflow-hidden">
          <ChatPanel
            messages={messages}
            isStreaming={isStreaming}
            onSendMessage={sendMessage}
          />
        </main>
        <RightPanel tracker={tracker} onInvestigate={sendMessage} />
      </div>
    </div>
  );
}
