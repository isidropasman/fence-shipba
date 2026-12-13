import { defineConfig } from "drizzle-kit";

export default defineConfig({
  dialect: "postgresql",
  schema: "./src/schema.ts",
  out: "../../infrastructure/migrations",
  dbCredentials: { url: process.env.DATABASE_URL ?? "postgres://immune:immune@localhost:55480/immune" },
});
