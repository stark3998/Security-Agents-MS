// src/components/tracker/ActiveTracker.tsx

import { useState } from "react";
import type { TrackedItem } from "../../types/events";

interface Props {
  pins: TrackedItem[];
  onAdd: (type: TrackedItem["type"], value: string) => void;
  onRemove: (id: string) => void;
  onInvestigate: (msg: string) => void;
}

export function ActiveTracker({ pins, onAdd, onRemove, onInvestigate }: Props) {
  const [type, setType] = useState<TrackedItem["type"]>("Alert");
  const [value, setValue] = useState("");

  const handleAdd = () => {
    if (!value.trim()) return;
    onAdd(type, value.trim());
    setValue("");
  };

  return (
    <div className="flex flex-col h-full p-4">
      <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wide mb-3">
        📌 Active Tracker
      </h3>

      <div className="space-y-2 mb-4">
        <div>
          <label htmlFor="tracker-type" className="text-xs text-gray-500">
            Artifact Type
          </label>
          <select
            id="tracker-type"
            value={type}
            onChange={(e) => setType(e.target.value as TrackedItem["type"])}
            className="w-full mt-1 px-2 py-1.5 text-sm border border-gray-300 rounded focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option>Alert</option>
            <option>Case</option>
            <option>IP</option>
            <option>Model</option>
            <option>Agent</option>
            <option>Prompt-Hash</option>
            <option>Session</option>
            <option>User</option>
          </select>
        </div>
        <div>
          <label htmlFor="tracker-value" className="text-xs text-gray-500">
            ID / Value
          </label>
          <input
            id="tracker-value"
            type="text"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Enter ID or value"
            className="w-full mt-1 px-2 py-1.5 text-sm border border-gray-300 rounded focus:outline-none focus:ring-2 focus:ring-blue-500"
            onKeyDown={(e) => e.key === "Enter" && handleAdd()}
          />
        </div>
        <button
          onClick={handleAdd}
          className="w-full py-1.5 text-sm bg-white border border-gray-300 rounded hover:bg-gray-50 transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500"
        >
          Add to Tracker
        </button>
      </div>

      <div className="flex-1 overflow-y-auto space-y-2">
        {pins.map((pin) => (
          <div
            key={pin.id}
            role="button"
            tabIndex={0}
            className="group flex items-center justify-between px-3 py-2 bg-gray-50 rounded cursor-pointer hover:bg-blue-50 focus:outline-none focus:ring-2 focus:ring-blue-500"
            onClick={() =>
              onInvestigate(`Investigate ${pin.type.toLowerCase()}: ${pin.value}`)
            }
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                onInvestigate(`Investigate ${pin.type.toLowerCase()}: ${pin.value}`);
              }
            }}
          >
            <div className="min-w-0">
              <span className="text-xs font-medium text-gray-500">{pin.type}</span>
              <p className="text-xs text-gray-800 font-mono truncate max-w-[160px]">
                {pin.value}
              </p>
            </div>
            <button
              onClick={(e) => {
                e.stopPropagation();
                onRemove(pin.id);
              }}
              aria-label={`Remove ${pin.type} ${pin.value}`}
              className="opacity-0 group-hover:opacity-100 text-gray-400 hover:text-red-500 text-xs ml-2 flex-shrink-0 focus:outline-none focus:ring-2 focus:ring-red-500 focus:opacity-100"
            >
              ✕
            </button>
          </div>
        ))}
        {pins.length === 0 && (
          <p className="text-xs text-gray-300 italic text-center mt-4">
            No items tracked
          </p>
        )}
      </div>
    </div>
  );
}
