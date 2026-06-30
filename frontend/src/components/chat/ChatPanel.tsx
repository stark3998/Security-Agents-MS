// src/components/chat/ChatPanel.tsx

import { useEffect, useRef } from "react";
import { MessageBubble } from "./MessageBubble";
import { InputBar } from "./InputBar";
import type { Message } from "../../types/events";

interface Props {
  messages: Message[];
  isStreaming: boolean;
  onSendMessage: (msg: string) => void;
}

export function ChatPanel({ messages, isStreaming, onSendMessage }: Props) {
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  return (
    <div className="flex flex-col h-full">
      <main className="flex-1 overflow-y-auto px-8 py-6 space-y-4">
        {messages.length === 0 && (
          <div className="flex flex-col items-center justify-center h-full text-center">
            <h1 className="text-3xl font-bold text-gray-800 mb-3">
              SecOps Multi-Agent Fleet
            </h1>
            <p className="text-gray-500 max-w-lg">
              Ask me to hunt for threats across Entra ID, Azure Diagnostics, GenAI
              telemetry, and Defender — I correlate multiple signals and run
              AI-runtime threat detection (prompt injection, jailbreak, AI cost
              abuse, malicious models), tagged to MITRE ATLAS &amp; OWASP LLM.
            </p>
            <div className="flex flex-wrap gap-2 justify-center mt-4 max-w-lg">
              {[
                "Correlate all signals for the last hour and hunt AI threats",
                "Hunt prompt injection attempts in GenAI traffic for the last hour",
                "Hunt AI cost and rate-limit abuse in the last hour",
              ].map((prompt) => (
                <button
                  key={prompt}
                  onClick={() => onSendMessage(prompt)}
                  disabled={isStreaming}
                  className="text-xs bg-blue-50 text-blue-700 border border-blue-200 rounded px-2 py-1 hover:bg-blue-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                >
                  {prompt}
                </button>
              ))}
            </div>
          </div>
        )}
        {messages.map((msg) => (
          <MessageBubble key={msg.id} message={msg} />
        ))}
        <div ref={bottomRef} />
      </main>
      <InputBar onSend={onSendMessage} disabled={isStreaming} />
    </div>
  );
}
