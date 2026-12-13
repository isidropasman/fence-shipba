import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");

export const BUILDS = {
  affected: { appVersion: "2.3.0", deploymentId: "ledgerly-2.3.0-affected" },
  fixed: { appVersion: "2.3.1", deploymentId: "ledgerly-2.3.1-fixed" },
} as const;

/** `.env.generated` is written by `pnpm seed`; it carries the agent key and application id for the protected instance. */
export function readGeneratedEnv(file = resolve(repoRoot, ".env.generated")): Record<string, string> {
  if (!existsSync(file)) return {};
  const out: Record<string, string> = {};
  for (const line of readFileSync(file, "utf8").split("\n")) {
    const match = /^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/.exec(line);
    if (match?.[1]) out[match[1]] = (match[2] ?? "").replace(/^["']|["']$/g, "");
  }
  return out;
}

export interface LaunchOptions {
  variant: "protected" | "unprotected";
  fixed?: boolean;
  port?: number;
  controlPort?: number;
  extraEnv?: Record<string, string>;
  stdio?: "inherit" | "pipe" | "ignore";
}

export function launch(options: LaunchOptions): ChildProcess {
  const build = options.fixed ? BUILDS.fixed : BUILDS.affected;
  const port = options.port ?? (options.variant === "protected" ? 4202 : 4201);
  const env: Record<string, string | undefined> = {
    ...process.env,
    LEDGERLY_VARIANT: options.variant,
    PORT: String(port),
    CONTROL_PORT: String(options.controlPort ?? port + 10),
    FIXED: options.fixed ? "1" : "0",
    IMMUNE_APP_VERSION: build.appVersion,
    IMMUNE_DEPLOYMENT_ID: build.deploymentId,
    NODE_OPTIONS: "",
  };
  if (options.variant === "protected") {
    const generated = readGeneratedEnv();
    for (const key of ["IMMUNE_API_KEY", "IMMUNE_APP_ID", "IMMUNE_CONTROL_PLANE_URL"]) {
      if (generated[key] && !env[key]) env[key] = generated[key];
    }
    env.IMMUNE_CACHE_DIR ??= resolve(here, "../.immune");
    env.NODE_OPTIONS = "--require @immune/node/register";
  } else {
    for (const key of Object.keys(env)) if (key.startsWith("IMMUNE_API") || key === "IMMUNE_APP_ID") delete env[key];
  }
  Object.assign(env, options.extraEnv ?? {});
  return spawn(process.execPath, ["--import", "tsx", resolve(here, "server.ts")], { cwd: resolve(here, ".."), env, stdio: options.stdio ?? "inherit" });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const mode = process.argv[2] ?? "both";
  const fixed = process.argv.includes("--fixed");
  const children: ChildProcess[] = [];
  if (mode === "unprotected" || mode === "both") children.push(launch({ variant: "unprotected", fixed: mode === "both" ? false : fixed }));
  if (mode === "protected" || mode === "both") children.push(launch({ variant: "protected", fixed }));
  const stop = () => {
    for (const child of children) child.kill("SIGTERM");
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}
