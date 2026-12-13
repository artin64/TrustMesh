import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

const apiProxyTarget = process.env.API_PROXY?.trim();

const requireExplicitApiProxy: Plugin = {
  name: "trustmesh-explicit-api-proxy",
  configureServer(server) {
    if (apiProxyTarget) return;
    console.warn("[TRUSTMESH] API_PROXY is unset. Local /api requests are blocked; set it to the TRUSTMESH backend before signing in.");
    server.middlewares.use("/api", (_req, res) => {
      res.statusCode = 503;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("Cache-Control", "no-store");
      res.end(JSON.stringify({ error: {
        code: "api_proxy_not_configured",
        message: "Local API access is disabled. Set API_PROXY to the TRUSTMESH backend and restart the frontend.",
      } }));
    });
  },
};

export default defineConfig({
  plugins: [react(), requireExplicitApiProxy],
  server: {
    port: 5173,
    proxy: apiProxyTarget ? { "/api": { target: apiProxyTarget, changeOrigin: false } } : undefined,
  },
  build: { target: "es2020", sourcemap: false },
});
