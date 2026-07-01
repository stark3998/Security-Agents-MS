// src/components/sidebar/AIThreatHunt.tsx

import { m } from "motion/react";
import { SectionCard } from "../ui/SectionCard";
import { BrainIcon, LinkIcon } from "../ui/icons";

interface Props {
  onSearch: (msg: string) => void;
  disabled: boolean;
}

/**
 * Severity-tinted hunt chips. The `message` strings are load-bearing — the
 * backend selects a scenario by keyword-matching the text sent to /api/chat,
 * so they must stay exactly as-is.
 */
const HUNTS: Array<{ label: string; message: string; tone: string }> = [
  {
    label: "Prompt Injection",
    message: "Hunt prompt injection attempts in GenAI traffic for the last hour",
    // injection → primary/violet (chip text uses the brighter primary-chip token in dark)
    tone: "border-primary/25 bg-primary/10 text-primary-chip hover:bg-primary/15 focus-visible:ring-primary",
  },
  {
    label: "AI Cost Abuse",
    message: "Hunt AI cost and rate-limit abuse in the last hour",
    // cost → medium/amber
    tone: "border-severity-medium/25 bg-severity-medium/10 text-severity-medium hover:bg-severity-medium/15 focus-visible:ring-severity-medium",
  },
  {
    label: "Compromised AI Account",
    message:
      "Hunt for compromised AI accounts (failed GenAI calls + failed sign-ins) in the last hour",
    // account → high/orange
    tone: "border-severity-high/25 bg-severity-high/10 text-severity-high hover:bg-severity-high/15 focus-visible:ring-severity-high",
  },
  {
    label: "Malicious Model",
    message: "Detect malicious or unsanctioned AI models in the last hour",
    // model → critical/red
    tone: "border-severity-critical/25 bg-severity-critical/10 text-severity-critical hover:bg-severity-critical/15 focus-visible:ring-severity-critical",
  },
];

export function AIThreatHunt({ onSearch, disabled }: Props) {
  return (
    <SectionCard icon={<BrainIcon width={14} height={14} />} title="AI Threat Hunting">
      <div className="space-y-2">
        <div className="grid grid-cols-2 gap-2">
          {HUNTS.map((hunt) => (
            <m.button
              key={hunt.label}
              onClick={() => onSearch(hunt.message)}
              disabled={disabled}
              whileHover={disabled ? undefined : { y: -2 }}
              whileTap={disabled ? undefined : { scale: 0.96 }}
              className={`rounded-lg border px-2 py-2 text-[11px] font-medium leading-tight transition-colors disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-surface ${hunt.tone}`}
            >
              {hunt.label}
            </m.button>
          ))}
        </div>
        <m.button
          onClick={() => onSearch("Correlate all signals for the last hour and hunt AI threats")}
          disabled={disabled}
          whileHover={disabled ? undefined : { y: -2 }}
          whileTap={disabled ? undefined : { scale: 0.98 }}
          className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-accent/40 bg-accent/15 px-2 py-2 text-xs font-semibold text-accent transition-colors hover:bg-accent/25 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
        >
          <LinkIcon width={14} height={14} />
          Correlate All Signals
        </m.button>
      </div>
    </SectionCard>
  );
}
