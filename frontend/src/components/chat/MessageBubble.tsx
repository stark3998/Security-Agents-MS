// src/components/chat/MessageBubble.tsx

import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import type { Message } from "../../types/events";

interface Props {
  message: Message;
}

export function MessageBubble({ message }: Props) {
  const isUser = message.role === "user";

  return (
    <div className={`flex gap-3 ${isUser ? "flex-row-reverse" : "flex-row"}`}>
      <div
        className={`w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0 text-sm
          ${isUser ? "bg-red-500 text-white" : "bg-orange-500 text-white"}`}
        aria-hidden="true"
      >
        {isUser ? "👤" : "🤖"}
      </div>
      <div
        className={`max-w-[80%] rounded-lg px-4 py-3 text-sm
          ${isUser
            ? "bg-gray-100 text-gray-800"
            : "bg-white border border-gray-200 text-gray-800"
          }`}
      >
        {isUser ? (
          <p>{message.content}</p>
        ) : (
          <ReactMarkdown
            remarkPlugins={[remarkGfm]}
            components={{
              table: ({ ...props }) => (
                <div className="overflow-x-auto my-2">
                  <table className="text-xs border-collapse w-full" {...props} />
                </div>
              ),
              th: ({ ...props }) => (
                <th
                  className="border border-gray-300 px-2 py-1 bg-gray-50 text-left font-semibold"
                  {...props}
                />
              ),
              td: ({ ...props }) => (
                <td className="border border-gray-300 px-2 py-1" {...props} />
              ),
              code: ({ children, ...props }) => (
                <code
                  className="bg-gray-100 rounded px-1 text-xs font-mono"
                  {...props}
                >
                  {children}
                </code>
              ),
            }}
          >
            {message.content}
          </ReactMarkdown>
        )}
      </div>
    </div>
  );
}
