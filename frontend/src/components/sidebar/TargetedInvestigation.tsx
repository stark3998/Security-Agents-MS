// src/components/sidebar/TargetedInvestigation.tsx

import { useState } from "react";

interface Props {
  onSearch: (msg: string) => void;
  disabled: boolean;
}

export function TargetedInvestigation({ onSearch, disabled }: Props) {
  const [value, setValue] = useState("");

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" && value.trim()) {
      onSearch(`Investigate: ${value.trim()}`);
    }
  };

  return (
    <div>
      <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wide mb-3">
        ⚡ Targeted Investigations
      </h3>
      <p className="text-xs text-gray-400 mb-2">Enter Alert, Case, or IP:</p>
      <input
        type="text"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={handleKeyDown}
        placeholder="e.g. alert-id or 1.2.3.4"
        className="w-full px-2 py-1.5 text-sm border border-gray-300 rounded mb-2 focus:outline-none focus:ring-2 focus:ring-blue-500"
      />
      <div className="grid grid-cols-2 gap-2">
        <button
          onClick={() => value.trim() && onSearch(`Get case details for: ${value.trim()}`)}
          disabled={disabled || !value.trim()}
          className="px-2 py-1.5 text-xs border border-gray-300 rounded hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
        >
          Get Case
        </button>
        <button
          onClick={() => value.trim() && onSearch(`Get alert details for: ${value.trim()}`)}
          disabled={disabled || !value.trim()}
          className="px-2 py-1.5 text-xs border border-gray-300 rounded hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
        >
          Get Alert
        </button>
      </div>
    </div>
  );
}
