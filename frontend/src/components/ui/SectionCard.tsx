// src/components/ui/SectionCard.tsx

import type { ReactNode } from "react";

interface Props {
  icon: ReactNode;
  title: string;
  /** Optional subtitle shown under the title. */
  subtitle?: string;
  children: ReactNode;
  className?: string;
}

/**
 * Consistent sidebar section card: a token-styled surface with an icon header.
 * Used across the sidebar tools and tracker for a cohesive command-center look.
 */
export function SectionCard({ icon, title, subtitle, children, className }: Props) {
  return (
    <section
      className={`rounded-xl border border-border bg-surface p-3.5 shadow-sm ${className ?? ""}`}
    >
      <header className="mb-3 flex items-center gap-2">
        <span
          className="grid h-6 w-6 flex-none place-items-center rounded-md bg-surface-2 text-muted"
          aria-hidden="true"
        >
          {icon}
        </span>
        <div className="min-w-0">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-fg">
            {title}
          </h3>
          {subtitle && <p className="mt-0.5 text-[11px] leading-tight text-muted">{subtitle}</p>}
        </div>
      </header>
      {children}
    </section>
  );
}
