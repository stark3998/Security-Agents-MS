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
    <aside className="flex w-[260px] flex-none flex-col border-l border-border bg-canvas">
      <ActiveTracker
        pins={tracker.pins}
        onAdd={tracker.addPin}
        onRemove={tracker.removePin}
        onInvestigate={onInvestigate}
      />
    </aside>
  );
}
