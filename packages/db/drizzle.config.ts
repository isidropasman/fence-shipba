import { defineConfig } from "drizzle-kit";

export default defineConfig({
  dialect: "postgresql",
  schema: "./src/schema.ts",
  out: "../../infrastructure/migrations",
  dbCredentials: { url: process.env.DATABASE_URL ?? "postgres://fence:fence@localhost:55480/fence" },
});
