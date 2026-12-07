import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath, URL } from "node:url";

// Frontend React de CyberGuard.
// - `npm run build`  -> genera web/dist, que sirve el backend Express en http://localhost:3080
// - `npm run dev:web` -> servidor de desarrollo con recarga en caliente (http://localhost:5173),
//                        que reenvía /api al backend Express (debe estar corriendo con `npm start`).
export default defineConfig({
  root: fileURLToPath(new URL(".", import.meta.url)),
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) }
  },
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:3080" }
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    chunkSizeWarningLimit: 900
  }
});
