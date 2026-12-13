import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  // Not *.spec.ts: the workspace `test` script runs vitest, which would pick those up.
  testMatch: "**/*.pw.ts",
  timeout: 30_000,
  use: { baseURL: process.env.DASHBOARD_URL ?? "http://localhost:4000" },
  webServer: {
    command: "pnpm start",
    url: "http://localhost:4000",
    reuseExistingServer: true,
    timeout: 60_000,
  },
});
