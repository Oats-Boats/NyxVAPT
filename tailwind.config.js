/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        aegis: {
          bg: "#0f1419",
          surface: "#1a1f2e",
          border: "#2d3748",
          accent: "#3b82f6",
          accentHover: "#2563eb",
          critical: "#ef4444",
          high: "#f97316",
          medium: "#eab308",
          low: "#22c55e",
          info: "#64748b",
        },
      },
    },
  },
  plugins: [],
};
