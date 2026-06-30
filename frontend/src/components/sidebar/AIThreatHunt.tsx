// src/components/sidebar/AIThreatHunt.tsx

interface Props {
  onSearch: (msg: string) => void;
  disabled: boolean;
}

export function AIThreatHunt({ onSearch, disabled }: Props) {
  return (
    <div>
      <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wide mb-3">
        🧠 AI Threat Hunting
      </h3>
      <div className="space-y-2">
        <div className="grid grid-cols-2 gap-2">
          <button
            onClick={() =>
              onSearch("Hunt prompt injection attempts in GenAI traffic for the last hour")
            }
            disabled={disabled}
            className="px-2 py-1.5 text-xs bg-purple-50 text-purple-700 border border-purple-200 rounded hover:bg-purple-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            💉 Hunt: Prompt Injection
          </button>
          <button
            onClick={() => onSearch("Hunt AI cost and rate-limit abuse in the last hour")}
            disabled={disabled}
            className="px-2 py-1.5 text-xs bg-amber-50 text-amber-700 border border-amber-200 rounded hover:bg-amber-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            💸 Hunt: AI Cost Abuse
          </button>
          <button
            onClick={() =>
              onSearch(
                "Hunt for compromised AI accounts (failed GenAI calls + failed sign-ins) in the last hour",
              )
            }
            disabled={disabled}
            className="px-2 py-1.5 text-xs bg-orange-50 text-orange-700 border border-orange-200 rounded hover:bg-orange-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            🕵 Hunt: Compromised AI Account
          </button>
          <button
            onClick={() =>
              onSearch("Detect malicious or unsanctioned AI models in the last hour")
            }
            disabled={disabled}
            className="px-2 py-1.5 text-xs bg-rose-50 text-rose-700 border border-rose-200 rounded hover:bg-rose-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            🧪 Hunt: Malicious Model
          </button>
        </div>
        <button
          onClick={() =>
            onSearch("Correlate all signals for the last hour and hunt AI threats")
          }
          disabled={disabled}
          className="w-full px-2 py-1.5 text-xs bg-indigo-600 text-white border border-indigo-700 rounded hover:bg-indigo-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
        >
          🔗 Correlate All Signals
        </button>
      </div>
    </div>
  );
}
