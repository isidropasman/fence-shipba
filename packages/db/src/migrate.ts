import { fileURLToPath } from "node:url";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import postgres from "postgres";
import { createDb, DEFAULT_DATABASE_URL } from "./index";

export const MIGRATIONS_DIR = fileURLToPath(new URL("../../../infrastructure/migrations", import.meta.url));

export async function runMigrations(url: string = process.env.DATABASE_URL ?? DEFAULT_DATABASE_URL): Promise<void> {
  const handle = createDb(url, { max: 1 });
  try {
    await migrate(handle.db, { migrationsFolder: MIGRATIONS_DIR });
  } finally {
    await handle.close();
  }
}

function adminUrl(url: string): { admin: string; name: string } {
  const u = new URL(url);
  const name = u.pathname.replace(/^\//, "");
  u.pathname = "/postgres";
  return { admin: u.toString(), name };
}

/** Test helper: creates an empty database next to the configured one and migrates it. */
export async function createScratchDatabase(baseUrl: string = process.env.DATABASE_URL ?? DEFAULT_DATABASE_URL): Promise<{ url: string; drop(): Promise<void> }> {
  const { admin } = adminUrl(baseUrl);
  const name = `immune_test_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const sql = postgres(admin, { max: 1, onnotice: () => undefined });
  await sql.unsafe(`CREATE DATABASE "${name}"`);
  await sql.end();
  const u = new URL(baseUrl);
  u.pathname = `/${name}`;
  const url = u.toString();
  await runMigrations(url);
  return {
    url,
    drop: async () => {
      const s = postgres(admin, { max: 1, onnotice: () => undefined });
      await s.unsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
      await s.end();
    },
  };
}
