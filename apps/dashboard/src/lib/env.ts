import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

export interface DashboardEnv {
  controlPlaneUrl: string;
  userToken: string | null;
  defaultApplicationId: string | null;
  tenantId: string | null;
  envFile: string | null;
  demoUnprotectedUrl: string;
  demoProtectedUrl: string;
  demoUnprotectedControlUrl: string;
  demoProtectedControlUrl: string;
  /** Application shown in the left panel of /demo/firewall. The only source of that URL: nothing from the request is ever framed. */
  demoTargetUrl: string | null;
}

let cache: { file: string; mtimeMs: number; values: Record<string, string> } | null = null;

function findEnvFile(): string | null {
  let dir = process.cwd();
  for (let i = 0; i < 5; i++) {
    const candidate = path.join(dir, ".env.generated");
    if (existsSync(candidate)) return candidate;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function parseEnv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq < 1) continue;
    const key = line.slice(0, eq).replace(/^export\s+/, "").trim();
    out[key] = line.slice(eq + 1).trim().replace(/^(['"])(.*)\1$/, "$2");
  }
  return out;
}

// Re-read on mtime change: `pnpm seed` may rewrite the file while the dashboard is running.
function generated(): { file: string | null; values: Record<string, string> } {
  const file = findEnvFile();
  if (!file) return { file: null, values: {} };
  const mtimeMs = statSync(file).mtimeMs;
  if (!cache || cache.file !== file || cache.mtimeMs !== mtimeMs) {
    cache = { file, mtimeMs, values: parseEnv(readFileSync(file, "utf8")) };
  }
  return { file, values: cache.values };
}

export function getEnv(): DashboardEnv {
  const { file, values } = generated();
  const pick = (key: string): string | null => process.env[key] ?? values[key] ?? null;
  return {
    controlPlaneUrl: (pick("IMMUNE_CONTROL_PLANE_URL") ?? "http://localhost:4100").replace(/\/+$/, ""),
    userToken: pick("IMMUNE_USER_TOKEN"),
    defaultApplicationId: pick("IMMUNE_APP_ID"),
    tenantId: pick("IMMUNE_TENANT_ID"),
    envFile: file,
    demoUnprotectedUrl: (pick("IMMUNE_DEMO_UNPROTECTED_URL") ?? "http://localhost:4201").replace(/\/+$/, ""),
    demoProtectedUrl: (pick("IMMUNE_DEMO_PROTECTED_URL") ?? "http://localhost:4202").replace(/\/+$/, ""),
    demoUnprotectedControlUrl: (pick("IMMUNE_DEMO_UNPROTECTED_CONTROL_URL") ?? "http://localhost:4211").replace(/\/+$/, ""),
    demoProtectedControlUrl: (pick("IMMUNE_DEMO_PROTECTED_CONTROL_URL") ?? "http://localhost:4212").replace(/\/+$/, ""),
    demoTargetUrl: pick("IMMUNE_DEMO_TARGET_URL"),
  };
}
