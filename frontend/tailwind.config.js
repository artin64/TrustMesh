/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#061016", 900: "#0B171E", 800: "#11212A", 700: "#203540", 600: "#3B5560", 300: "#9AAEB7", 200: "#D5E1E5" },
        paper: { DEFAULT: "#071118", edge: "#263A45", deep: "#101E27" },
        brand: { 50: "#102219", 100: "#1B3524", 600: "#8CE94C", 700: "#B4FF75" },
        signal: { DEFAULT: "#A2F457", dim: "#8AD63F" },
        ok: { DEFAULT: "#56D995", bg: "#10271C" },
        bad: { DEFAULT: "#FF777B", bg: "#30191D" },
        warn: { DEFAULT: "#FFD274", bg: "#2A2418" },
        mute: { DEFAULT: "#A4B3BB", bg: "#17242C" },
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', '"Segoe UI"', 'Roboto', '"Helvetica Neue"', 'Arial', 'sans-serif'],
        mono: ['ui-monospace', '"SF Mono"', '"JetBrains Mono"', 'Menlo', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
