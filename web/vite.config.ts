import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/**
 * Copies Swagger UI from node_modules into dist/docs/, next to
 * public/docs/index.html, so the server binary serves /docs without a CDN.
 */
function swaggerUI(): Plugin {
  const dir = path.dirname(createRequire(import.meta.url).resolve("swagger-ui-dist/package.json"));
  return {
    name: "daemon-swagger-ui",
    apply: "build",
    generateBundle() {
      const files: [string, string][] = [
        ["swagger-ui-bundle.js", "docs/swagger-ui-bundle.js"],
        ["swagger-ui.css", "docs/swagger-ui.css"],
        // Apache-2.0 requires shipping the license and notices with the code.
        ["LICENSE", "docs/swagger-ui.LICENSE.txt"],
        ["NOTICE", "docs/swagger-ui.NOTICE.txt"],
        ["swagger-ui-bundle.js.LICENSE.txt", "docs/swagger-ui-bundle.js.LICENSE.txt"],
      ];
      for (const [from, to] of files) {
        this.emitFile({ type: "asset", fileName: to, source: readFileSync(path.join(dir, from)) });
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), swaggerUI()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "src") },
  },
  server: {
    // Dev only: forward API calls to a local daemon-server.
    proxy: {
      "/api": "http://127.0.0.1:8080",
      "/healthz": "http://127.0.0.1:8080",
      "/openapi.yaml": "http://127.0.0.1:8080",
    },
  },
});
