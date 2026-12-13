import { defineConfig } from "tsup";

export default defineConfig({
  entry: { cli: "src/cli.ts" },
  format: ["cjs"],
  target: "node20",
  platform: "node",
  splitting: false,
  minify: true,
  // The GitHub Action runs this file with no node_modules next to it.
  noExternal: [/.*/],
  outExtension: () => ({ js: ".cjs" }),
});
