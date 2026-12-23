import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  build: { assetsInlineLimit: 0 }, // the server only allows files, nothing inline
  server: { host: "127.0.0.1", proxy: { "/api": { target: "http://127.0.0.1:8770", changeOrigin: true } } },
});
