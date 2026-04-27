/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          50: "#eff6ff",
          500: "#3b82f6",
          600: "#2563eb",
          700: "#1d4ed8",
        },
        threat: {
          safe: "#22c55e",
          low: "#84cc16",
          medium: "#f59e0b",
          high: "#ef4444",
          critical: "#7c3aed",
        },
      },
    },
  },
  plugins: [],
};
