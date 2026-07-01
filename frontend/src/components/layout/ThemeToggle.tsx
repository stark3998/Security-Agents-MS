// src/components/layout/ThemeToggle.tsx

import { AnimatePresence, m } from "motion/react";
import { useTheme } from "../../theme/ThemeProvider";
import { MoonIcon, SunIcon } from "../ui/icons";

/**
 * Accessible theme toggle with an animated sun/moon cross-fade.
 * Motion is minimized automatically under `prefers-reduced-motion` via the
 * app-level <MotionConfig reducedMotion="user">.
 */
export function ThemeToggle() {
  const { theme, toggle } = useTheme();
  const isDark = theme === "dark";

  return (
    <m.button
      type="button"
      onClick={toggle}
      whileHover={{ y: -1 }}
      whileTap={{ scale: 0.92 }}
      aria-label={isDark ? "Switch to light theme" : "Switch to dark theme"}
      aria-pressed={isDark}
      className="relative grid h-8 w-8 place-items-center rounded-lg border border-border bg-surface-2 text-muted transition-colors hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
    >
      <AnimatePresence mode="wait" initial={false}>
        <m.span
          key={isDark ? "moon" : "sun"}
          initial={{ opacity: 0, rotate: -45, scale: 0.6 }}
          animate={{ opacity: 1, rotate: 0, scale: 1 }}
          exit={{ opacity: 0, rotate: 45, scale: 0.6 }}
          transition={{ duration: 0.18 }}
          className="absolute inset-0 grid place-items-center"
        >
          {isDark ? <MoonIcon /> : <SunIcon />}
        </m.span>
      </AnimatePresence>
    </m.button>
  );
}
