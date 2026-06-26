// src/components/layout/RightPanel.tsx

import { ActiveTracker } from "../tracker/ActiveTracker";
import type { useTracker } from "../../hooks/useTracker";

type TrackerState = ReturnType<typeof useTracker>;

interface Props {
  tracker: TrackerState;
  onInvestigate: (msg: string) => void;
}

export function RightPanel({ tracker, onInvestigate }: Props) {
  return (
    <aside className="w-[260px] border-l border-gray-200 flex flex-col bg-white">
      <ActiveTracker
        pins={tracker.pins}
        onAdd={tracker.addPin}
        onRemove={tracker.removePin}
        onInvestigate={onInvestigate}
      />
    </aside>
  );
}
