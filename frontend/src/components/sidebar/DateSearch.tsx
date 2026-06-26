// src/components/sidebar/DateSearch.tsx

import { useState } from "react";

interface Props {
  onSearch: (msg: string) => void;
  disabled: boolean;
}

export function DateSearch({ onSearch, disabled }: Props) {
  const today = new Date().toISOString().split("T")[0];
  const yesterday = new Date(Date.now() - 86400000).toISOString().split("T")[0];
  const [startDate, setStartDate] = useState(yesterday);
  const [endDate, setEndDate] = useState(today);

  return (
    <div>
      <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wide mb-3">
        📅 Date-Specific Searches
      </h3>
      <div className="space-y-2">
        <div>
          <label className="text-xs text-gray-500">Start Date</label>
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className="w-full mt-1 px-2 py-1.5 text-sm border border-gray-300 rounded focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>
        <div>
          <label className="text-xs text-gray-500">End Date</label>
          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="w-full mt-1 px-2 py-1.5 text-sm border border-gray-300 rounded focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>
        <div className="grid grid-cols-2 gap-2 pt-1">
          <button
            onClick={() => onSearch(`Hunt all IOCs from ${startDate} to ${endDate}`)}
            disabled={disabled}
            className="px-2 py-1.5 text-xs bg-blue-50 text-blue-700 border border-blue-200 rounded hover:bg-blue-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            🌐 Hunt: All IOCs in Timeframe
          </button>
          <button
            onClick={() => onSearch(`Hunt security alerts from ${startDate} to ${endDate}`)}
            disabled={disabled}
            className="px-2 py-1.5 text-xs bg-red-50 text-red-700 border border-red-200 rounded hover:bg-red-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            🚨 Hunt: Alerts in Timeframe
          </button>
        </div>
      </div>
    </div>
  );
}
