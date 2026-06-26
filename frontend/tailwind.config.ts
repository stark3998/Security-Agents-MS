import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          green: "#86BC25",
          black: "#000000",
          dark: "#1a1a1a",
        },
      },
    },
  },
  plugins: [],
} satisfies Config;
