// src/components/sidebar/TargetedInvestigation.tsx

import { useState } from "react";
import { m } from "motion/react";
import { SectionCard } from "../ui/SectionCard";
import { TargetIcon } from "../ui/icons";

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

  const btnClass =
    "rounded-lg border border-border bg-surface-2 px-2 py-1.5 text-[11px] font-medium text-fg transition-colors hover:border-primary/50 hover:text-primary disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary";

  return (
    <SectionCard
      icon={<TargetIcon width={14} height={14} />}
      title="Targeted Investigations"
      subtitle="Enter an Alert, Case, or IP"
    >
      <label htmlFor="targeted-input" className="sr-only">
        Alert, Case, or IP
      </label>
      <input
        id="targeted-input"
        type="text"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={handleKeyDown}
        placeholder="e.g. alert-id or 1.2.3.4"
        className="mb-2 w-full rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-sm text-fg placeholder:text-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      />
      <div className="grid grid-cols-2 gap-2">
        <m.button
          onClick={() => value.trim() && onSearch(`Get case details for: ${value.trim()}`)}
          disabled={disabled || !value.trim()}
          whileTap={{ scale: 0.96 }}
          className={btnClass}
        >
          Get Case
        </m.button>
        <m.button
          onClick={() => value.trim() && onSearch(`Get alert details for: ${value.trim()}`)}
          disabled={disabled || !value.trim()}
          whileTap={{ scale: 0.96 }}
          className={btnClass}
        >
          Get Alert
        </m.button>
      </div>
    </SectionCard>
  );
}
