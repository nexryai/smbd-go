import { defineConfig } from "astro/config";
import tailwindcss from "@tailwindcss/vite";
import press from "@fumapress/astro";

export default defineConfig({
  site: process.env.DOCS_SITE_URL,
  base: process.env.DOCS_BASE_PATH ?? "/",
  markdown: { syntaxHighlight: false },
  integrations: [
    press({
      collections: { docs: { dir: "content" } },
      mdastPlugins: [{
        name: "preserve-code-element",
        code(node, ctx) {
          ctx.setProperty(node, "data", { ...node.data, hName: "code" });
        },
      }],
    }),
  ],
  vite: { plugins: [tailwindcss()] },
});
