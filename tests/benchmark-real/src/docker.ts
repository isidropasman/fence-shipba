import { execFile } from "node:child_process";
import type { Result } from "./result";

export type CommandError = { code: "command_failed"; command: string; message: string };

function run(
  command: string,
  args: readonly string[],
  timeoutMs: number,
): Promise<Result<string, CommandError>> {
  return new Promise((resolve) => {
    execFile(command, [...args], { timeout: timeoutMs }, (error, stdout, stderr) => {
      if (error === null) resolve({ ok: true, value: stdout });
      else {
        resolve({
          ok: false,
          error: {
            code: "command_failed",
            command: `${command} ${args.join(" ")}`,
            message: stderr.trim() || error.message,
          },
        });
      }
    });
  });
}

/** Recreates the container, so every arm starts from the same application state. */
export function composeRecreate(composeFile: string): Promise<Result<string, CommandError>> {
  return run("docker", ["compose", "-f", composeFile, "up", "-d", "--force-recreate"], 180_000);
}

export function composeDown(composeFile: string): Promise<Result<string, CommandError>> {
  return run("docker", ["compose", "-f", composeFile, "down", "--volumes"], 60_000);
}

export type WaitError = { code: "not_ready"; url: string; lastError: string };

export async function waitForHttp(url: URL, timeoutMs: number): Promise<Result<number, WaitError>> {
  const deadline = Date.now() + timeoutMs;
  let lastError = "no attempt";
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(2000) });
      await response.arrayBuffer();
      if (response.status < 500) return { ok: true, value: response.status };
      lastError = `status ${response.status}`;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return { ok: false, error: { code: "not_ready", url: url.href, lastError } };
}
