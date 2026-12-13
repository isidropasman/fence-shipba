import { type ChildProcess, spawn } from "node:child_process";
import { createServer } from "node:net";
import type { Result } from "@immune/shared-types";

export interface CommandFailure {
  reason: "spawn-error" | "non-zero-exit" | "timeout";
  exitCode: number | null;
  output: string;
}

const OUTPUT_TAIL = 6000;

export function childEnv(extra: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = { NODE_ENV: "production", NEXT_TELEMETRY_DISABLED: "1", CI: "1" };
  for (const name of ["PATH", "HOME", "TMPDIR", "USERPROFILE", "APPDATA", "npm_config_cache"]) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  return { ...env, ...extra };
}

function killGroup(child: ChildProcess, signal: NodeJS.Signals) {
  if (child.pid === undefined) return;
  try {
    process.kill(-child.pid, signal);
  } catch {
    child.kill(signal);
  }
}

export function runCommand(
  command: string,
  args: string[],
  options: { cwd: string; timeoutMs: number; env?: Record<string, string> },
): Promise<Result<string, CommandFailure>> {
  return new Promise((resolve) => {
    let output = "";
    let timedOut = false;
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env ?? childEnv(),
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    const collect = (chunk: Buffer) => {
      output = (output + chunk.toString("utf8")).slice(-OUTPUT_TAIL);
    };
    child.stdout?.on("data", collect);
    child.stderr?.on("data", collect);
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup(child, "SIGKILL");
    }, options.timeoutMs);
    child.once("error", (error) => {
      clearTimeout(timer);
      resolve({ ok: false, error: { reason: "spawn-error", exitCode: null, output: error.message } });
    });
    child.once("close", (exitCode) => {
      clearTimeout(timer);
      if (timedOut) resolve({ ok: false, error: { reason: "timeout", exitCode, output } });
      else if (exitCode !== 0) resolve({ ok: false, error: { reason: "non-zero-exit", exitCode, output } });
      else resolve({ ok: true, value: output });
    });
  });
}

export interface RunningApp {
  output(): string;
  exitCode(): number | null | undefined;
  stop(): Promise<void>;
}

export function startApp(args: string[], options: { cwd: string; env: Record<string, string> }): RunningApp {
  let output = "";
  let exit: number | null | undefined;
  const child = spawn(process.execPath, args, {
    cwd: options.cwd,
    env: options.env,
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
  const collect = (chunk: Buffer) => {
    output = (output + chunk.toString("utf8")).slice(-OUTPUT_TAIL);
  };
  child.stdout?.on("data", collect);
  child.stderr?.on("data", collect);
  child.once("error", (error) => {
    output += `\nspawn error: ${error.message}`;
    exit = null;
  });
  const closed = new Promise<void>((resolve) => {
    child.once("close", (code) => {
      exit = code;
      resolve();
    });
  });
  return {
    output: () => output,
    exitCode: () => exit,
    async stop() {
      if (exit !== undefined) return;
      killGroup(child, "SIGTERM");
      const forced = setTimeout(() => killGroup(child, "SIGKILL"), 3000);
      await closed;
      clearTimeout(forced);
    },
  };
}

export function freePort(): Promise<Result<number, string>> {
  return new Promise((resolve) => {
    const probe = createServer();
    probe.once("error", (error) => resolve({ ok: false, error: error.message }));
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() =>
        resolve(
          address && typeof address === "object"
            ? { ok: true, value: address.port }
            : { ok: false, error: "no address for the probe socket" },
        ),
      );
    });
  });
}
