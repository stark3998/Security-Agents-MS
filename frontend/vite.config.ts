import { defineConfig, type PluginOption } from "vite";
import react from "@vitejs/plugin-react";

const analyze = process.env.ANALYZE === "1" || process.env.ANALYZE === "true";

// rollup-plugin-visualizer is ESM-only, so it is dynamically imported (and only
// when ANALYZE is set) to avoid vite trying to `require()` it while bundling this
// config file.
async function analyzePlugins(): Promise<PluginOption[]> {
  if (!analyze) return [];
  const { visualizer } = await import("rollup-plugin-visualizer");
  return [
    visualizer({
      filename: "dist/stats.html",
      gzipSize: true,
      brotliSize: true,
      template: "treemap",
    }) as PluginOption,
  ];
}

export default defineConfig(async () => ({
  plugins: [react(), ...(await analyzePlugins())],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: process.env.API_PROXY_TARGET ?? "http://localhost:8000",
        changeOrigin: true,
      },
    },
  },
  build: {
    rollupOptions: {
      output: {
        // Split heavy/optional deps into their own chunks so the initial graph
        // stays small. MSAL is loaded on demand (LOCAL_MODE skips it entirely).
        manualChunks: {
          react: ["react", "react-dom"],
          markdown: ["react-markdown", "remark-gfm"],
          motion: ["motion"],
          msal: ["@azure/msal-react", "@azure/msal-browser"],
        },
      },
    },
  },
}));
