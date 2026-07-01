// tailwind.config.ts

import type { Config } from "tailwindcss";

/**
 * Semantic color tokens are backed by CSS custom properties defined in
 * `src/index.css` under `:root` (light) and `.dark` (dark). Each token uses
 * the `rgb(var(--c-X) / <alpha-value>)` pattern so Tailwind opacity modifiers
 * (e.g. `bg-surface/70`) work in both themes.
 */
const token = (name: string) => `rgb(var(${name}) / <alpha-value>)`;

export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: token("--c-canvas"),
        surface: {
          DEFAULT: token("--c-surface"),
          2: token("--c-surface-2"),
        },
        border: token("--c-border"),
        fg: token("--c-fg"),
        muted: token("--c-muted"),
        primary: {
          DEFAULT: token("--c-primary"),
          fg: token("--c-primary-fg"),
          chip: token("--c-primary-chip"),
        },
        accent: token("--c-accent"),
        severity: {
          critical: token("--c-sev-critical"),
          high: token("--c-sev-high"),
          medium: token("--c-sev-medium"),
          low: token("--c-sev-low"),
          info: token("--c-sev-info"),
        },
      },
      fontFamily: {
        sans: [
          "InterVariable",
          "Inter",
          "system-ui",
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "Roboto",
          "sans-serif",
        ],
        mono: [
          "JetBrains Mono Variable",
          "JetBrains Mono",
          "ui-monospace",
          "SFMono-Regular",
          "monospace",
        ],
      },
      boxShadow: {
        glow: "0 0 0 1px rgb(var(--c-primary) / 0.35), 0 0 24px -4px rgb(var(--c-primary) / 0.45)",
      },
      keyframes: {
        shimmer: {
          "0%": { backgroundPosition: "-200% 0" },
          "100%": { backgroundPosition: "200% 0" },
        },
        "caret-blink": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0" },
        },
      },
      animation: {
        shimmer: "shimmer 1.6s linear infinite",
        "caret-blink": "caret-blink 1s steps(1) infinite",
      },
    },
  },
  plugins: [],
} satisfies Config;
