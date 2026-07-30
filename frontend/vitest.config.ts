import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// Standalone Vitest config: the main vite.config.ts is an async factory (for the
// optional bundle analyzer), so tests use their own minimal, synchronous config.
export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    globals: true,
    css: false,
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.{test,spec}.{ts,tsx}"],
  },
});
