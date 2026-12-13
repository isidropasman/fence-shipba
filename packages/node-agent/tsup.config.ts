import { defineConfig } from "tsup";
export default defineConfig({
  entry: ["src/index.ts", "src/register.ts"],
  format: ["cjs", "esm"],
  target: "node20",
  platform: "node",
  splitting: false,
  noExternal: [/^@fence\//, /^zod/],
  dts: { resolve: [/^@fence\//] },
});
