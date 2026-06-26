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
              Ask me to hunt for threats, investigate alerts, or analyze Entra ID security events.
              I&apos;ll coordinate specialist agents to deliver a comprehensive security report.
            </p>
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
