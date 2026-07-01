// src/components/sidebar/DateSearch.tsx

import { useState } from "react";
import { m } from "motion/react";
import { SectionCard } from "../ui/SectionCard";
import { CalendarIcon } from "../ui/icons";

interface Props {
  onSearch: (msg: string) => void;
  disabled: boolean;
}

const inputClass =
  "w-full mt-1 rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-sm text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary [color-scheme:light] dark:[color-scheme:dark]";

export function DateSearch({ onSearch, disabled }: Props) {
  const today = new Date().toISOString().split("T")[0];
  const yesterday = new Date(Date.now() - 86400000).toISOString().split("T")[0];
  const [startDate, setStartDate] = useState(yesterday);
  const [endDate, setEndDate] = useState(today);

  return (
    <SectionCard icon={<CalendarIcon width={14} height={14} />} title="Date-Specific Searches">
      <div className="space-y-2.5">
        <div>
          <label htmlFor="date-search-start" className="text-[11px] font-medium text-muted">
            Start Date
          </label>
          <input
            id="date-search-start"
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor="date-search-end" className="text-[11px] font-medium text-muted">
            End Date
          </label>
          <input
            id="date-search-end"
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className={inputClass}
          />
        </div>
        <div className="grid grid-cols-2 gap-2 pt-0.5">
          <m.button
            onClick={() => onSearch(`Hunt all IOCs from ${startDate} to ${endDate}`)}
            disabled={disabled}
            whileHover={disabled ? undefined : { y: -2 }}
            whileTap={disabled ? undefined : { scale: 0.96 }}
            className="rounded-lg border border-severity-info/25 bg-severity-info/10 px-2 py-1.5 text-[11px] font-medium text-severity-info transition-colors hover:bg-severity-info/15 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-info focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
          >
            All IOCs in Timeframe
          </m.button>
          <m.button
            onClick={() => onSearch(`Hunt security alerts from ${startDate} to ${endDate}`)}
            disabled={disabled}
            whileHover={disabled ? undefined : { y: -2 }}
            whileTap={disabled ? undefined : { scale: 0.96 }}
            className="rounded-lg border border-severity-critical/25 bg-severity-critical/10 px-2 py-1.5 text-[11px] font-medium text-severity-critical transition-colors hover:bg-severity-critical/15 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-severity-critical focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
          >
            Alerts in Timeframe
          </m.button>
        </div>
      </div>
    </SectionCard>
  );
}
