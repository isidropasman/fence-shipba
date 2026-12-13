import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Result } from "@immune/security";

export type IsolationLevel = "docker-hardened" | "process-low-isolation";

export interface SandboxSpec {
  /** Container image (Docker runner). */
  image?: string;
  /** Working directory (process runner; the Docker runner uses the image's WORKDIR). */
  cwd?: string;
  command: string[];
  /** Synthetic configuration only. Checked by `findProductionCredentials` before anything starts. */
  env: Record<string, string>;
  /** Host files exposed to the sandbox, always read-only. */
  mounts?: { hostPath: string; containerPath: string }[];
  timeoutMs: number;
  limits?: { cpus?: number; memoryMb?: number; pids?: number };
  /** Default `none`. An internal network has no route outside the Docker host bridge. */
  network?: { kind: "none" } | { kind: "internal"; name: string };
}

export interface SandboxRun {
  isolation: IsolationLevel;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

export type SandboxError =
  | { code: "production-credentials"; keys: string[] }
  | { code: "invalid-spec"; message: string }
  | { code: "runtime-unavailable"; message: string }
  | { code: "spawn-failed"; message: string };

export interface SandboxRunner {
  readonly isolation: IsolationLevel;
  /** Stated honestly in every verification result that used this runner. */
  readonly limitations: readonly string[];
  run(spec: SandboxSpec): Promise<Result<SandboxRun, SandboxError>>;
}

const SYNTHETIC_KEY_PREFIX = "appclone-synthetic-";
const FORBIDDEN_KEYS = [
  /^DATABASE_URL$/i,
  /^(PG|POSTGRES|MYSQL|MONGO|REDIS)[A-Z_]*(URL|URI|PASSWORD|HOST)$/i,
  /^AWS_/i,
  /^(AZURE|GCP|GOOGLE)_[A-Z_]*(KEY|SECRET|CREDENTIALS|TOKEN)$/i,
  /^GOOGLE_APPLICATION_CREDENTIALS$/i,
  /^(ANTHROPIC|OPENAI|STRIPE|SLACK|GITHUB|GH|NPM|CLOUDFLARE|VERCEL|SENDGRID|TWILIO)_[A-Z_]*(KEY|TOKEN|SECRET)$/i,
  /^IMMUNE_(USER|MCP)_TOKEN$/i,
  /^IMMUNE_SLACK_SIGNING_SECRET$/i,
];
const FORBIDDEN_VALUES = [
  /^(postgres(ql)?|mysql|mongodb(\+srv)?|rediss?|amqps?):\/\//i,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsk-ant-[A-Za-z0-9_-]{8,}/,
  /\bsk_(live|test)_[A-Za-z0-9]{8,}/,
  /\bsk-[A-Za-z0-9]{32,}/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\bimmune_(ak|ut|mcp)_[A-Za-z0-9_-]{8,}/,
];

/** Names of variables that look like production credentials. A sandbox never starts when this is non-empty. */
export function findProductionCredentials(env: Record<string, string>): string[] {
  const found: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (key === "IMMUNE_API_KEY" && value.startsWith(SYNTHETIC_KEY_PREFIX)) continue;
    if (key === "IMMUNE_API_KEY" || FORBIDDEN_KEYS.some((pattern) => pattern.test(key)) || FORBIDDEN_VALUES.some((pattern) => pattern.test(value))) found.push(key);
  }
  return found.sort();
}

export function syntheticAgentKey(): string {
  return `${SYNTHETIC_KEY_PREFIX}${randomBytes(12).toString("hex")}`;
}

function validate(spec: SandboxSpec): SandboxError | undefined {
  const keys = findProductionCredentials(spec.env);
  if (keys.length > 0) return { code: "production-credentials", keys };
  if (spec.command.length === 0) return { code: "invalid-spec", message: "command is empty" };
  if (!Number.isFinite(spec.timeoutMs) || spec.timeoutMs < 100 || spec.timeoutMs > 15 * 60_000) return { code: "invalid-spec", message: "timeoutMs must be between 100 ms and 15 min" };
  for (const key of Object.keys(spec.env)) if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) return { code: "invalid-spec", message: `invalid env name ${key}` };
  return undefined;
}

const OUTPUT_CAP = 2_000_000;

function collect(child: ChildProcess): { stdout: () => string; stderr: () => string } {
  let out = "";
  let err = "";
  child.stdout?.on("data", (chunk: Buffer) => {
    if (out.length < OUTPUT_CAP) out += chunk.toString("utf8");
  });
  child.stderr?.on("data", (chunk: Buffer) => {
    if (err.length < OUTPUT_CAP) err += chunk.toString("utf8");
  });
  return { stdout: () => out, stderr: () => err };
}

function exec(file: string, args: string[], timeoutMs: number): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(file, args, { stdio: ["ignore", "pipe", "pipe"], shell: false });
    const output = collect(child);
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.once("error", (error) => {
      clearTimeout(timer);
      resolve({ code: null, stdout: "", stderr: error.message });
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout: output.stdout(), stderr: output.stderr() });
    });
  });
}

export async function dockerAvailable(dockerPath = "docker"): Promise<boolean> {
  const result = await exec(dockerPath, ["version", "--format", "{{.Server.Version}}"], 8_000);
  return result.code === 0;
}

export interface DockerRunnerOptions {
  dockerPath?: string;
  /** uid:gid inside the container. Never root. */
  user?: string;
}

/** Argument vector for `docker run`. Exported so the isolation flags are testable without a daemon. */
export function buildDockerArgs(spec: SandboxSpec, name: string, user = "1000:1000"): string[] {
  const limits = { cpus: spec.limits?.cpus ?? 1, memoryMb: spec.limits?.memoryMb ?? 512, pids: spec.limits?.pids ?? 256 };
  const args = [
    "run",
    "--rm",
    "--name",
    name,
    "--network",
    spec.network?.kind === "internal" ? spec.network.name : "none",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,nodev,size=64m",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--user",
    user,
    "--cpus",
    String(limits.cpus),
    "--memory",
    `${limits.memoryMb}m`,
    "--memory-swap",
    `${limits.memoryMb}m`,
    "--pids-limit",
    String(limits.pids),
    "--init",
    "--pull",
    "never",
  ];
  for (const mount of spec.mounts ?? []) args.push("--mount", `type=bind,source=${mount.hostPath},target=${mount.containerPath},readonly`);
  for (const [key, value] of Object.entries(spec.env)) args.push("--env", `${key}=${value}`);
  args.push(spec.image ?? "", ...spec.command);
  return args;
}

export class DockerSandboxRunner implements SandboxRunner {
  readonly isolation = "docker-hardened" as const;
  readonly limitations = [
    "Hardened Docker container (no network, read-only root, no capabilities, non-root, resource limits). It shares the host kernel: adequate for controlled test scenarios, not a boundary for arbitrary hostile workloads (see infrastructure/sandbox/README.md for the microVM path).",
  ] as const;
  private readonly dockerPath: string;
  private readonly user: string;

  constructor(options: DockerRunnerOptions = {}) {
    this.dockerPath = options.dockerPath ?? "docker";
    this.user = options.user ?? "1000:1000";
  }

  async run(spec: SandboxSpec): Promise<Result<SandboxRun, SandboxError>> {
    const invalid = validate(spec);
    if (invalid) return { ok: false, error: invalid };
    if (!spec.image || !/^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/.test(spec.image)) return { ok: false, error: { code: "invalid-spec", message: "a container image reference is required" } };
    if (/^(0|root)(:|$)/.test(this.user)) return { ok: false, error: { code: "invalid-spec", message: "sandbox containers never run as root" } };
    if (spec.network?.kind === "internal") {
      const inspect = await exec(this.dockerPath, ["network", "inspect", "--format", "{{.Internal}}", spec.network.name], 8_000);
      if (inspect.code !== 0 || inspect.stdout.trim() !== "true") return { ok: false, error: { code: "invalid-spec", message: "network must exist and be created with --internal" } };
    }
    if (!(await dockerAvailable(this.dockerPath))) return { ok: false, error: { code: "runtime-unavailable", message: "docker daemon is not reachable" } };

    const name = `appclone-${randomBytes(8).toString("hex")}`;
    const started = Date.now();
    return new Promise((resolve) => {
      const child = spawn(this.dockerPath, buildDockerArgs(spec, name, this.user), { stdio: ["ignore", "pipe", "pipe"], shell: false });
      const output = collect(child);
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        // Killing the CLI does not stop the container; remove it by name.
        void exec(this.dockerPath, ["rm", "--force", name], 15_000).then(() => child.kill("SIGKILL"));
      }, spec.timeoutMs);
      child.once("error", (error) => {
        clearTimeout(timer);
        resolve({ ok: false, error: { code: "spawn-failed", message: error.message } });
      });
      child.once("close", (code) => {
        clearTimeout(timer);
        void exec(this.dockerPath, ["rm", "--force", name], 15_000).then(() =>
          resolve({ ok: true, value: { isolation: this.isolation, exitCode: timedOut ? null : code, stdout: output.stdout(), stderr: output.stderr(), timedOut, durationMs: Date.now() - started } }),
        );
      });
    });
  }
}

/**
 * LOWER ISOLATION FALLBACK. A child process with a scrubbed environment, a throwaway working directory and a
 * wall-clock kill. No network, filesystem or privilege isolation: only for trusted first-party fixtures on a
 * developer machine when Docker is unavailable. Results carry this limitation.
 */
export class ProcessSandboxRunner implements SandboxRunner {
  readonly isolation = "process-low-isolation" as const;
  readonly limitations = [
    "LOW ISOLATION: ran as a plain child process (scrubbed environment and time limit only; no network, filesystem or privilege isolation). Not acceptable for untrusted code; re-run with the Docker or microVM runner before relying on this result.",
  ] as const;

  async run(spec: SandboxSpec): Promise<Result<SandboxRun, SandboxError>> {
    const invalid = validate(spec);
    if (invalid) return { ok: false, error: invalid };
    const [command, ...args] = spec.command;
    if (!command) return { ok: false, error: { code: "invalid-spec", message: "command is empty" } };
    const scratch = await mkdtemp(join(tmpdir(), "appclone-"));
    const started = Date.now();
    return new Promise((resolve) => {
      const child = spawn(command, args, {
        cwd: spec.cwd ?? scratch,
        env: { PATH: process.env.PATH ?? "", HOME: scratch, TMPDIR: scratch, ...spec.env },
        stdio: ["ignore", "pipe", "pipe"],
        shell: false,
        detached: true,
      });
      const output = collect(child);
      let timedOut = false;
      const killGroup = () => {
        try {
          if (child.pid) process.kill(-child.pid, "SIGKILL");
        } catch {
          child.kill("SIGKILL");
        }
      };
      const timer = setTimeout(() => {
        timedOut = true;
        killGroup();
      }, spec.timeoutMs);
      const finish = (result: Result<SandboxRun, SandboxError>) => {
        clearTimeout(timer);
        killGroup();
        void rm(scratch, { recursive: true, force: true }).then(() => resolve(result));
      };
      child.once("error", (error) => finish({ ok: false, error: { code: "spawn-failed", message: error.message } }));
      child.once("close", (code) =>
        finish({ ok: true, value: { isolation: this.isolation, exitCode: timedOut ? null : code, stdout: output.stdout(), stderr: output.stderr(), timedOut, durationMs: Date.now() - started } }),
      );
    });
  }
}

/** Caps how many sandboxes exist at once; extra runs wait in FIFO order. */
export class ConcurrencyLimitedRunner implements SandboxRunner {
  private active = 0;
  private peak = 0;
  private readonly waiting: (() => void)[] = [];

  constructor(
    private readonly inner: SandboxRunner,
    readonly maxConcurrent = 2,
  ) {
    if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1) throw new Error("maxConcurrent must be a positive integer");
  }

  get isolation(): IsolationLevel {
    return this.inner.isolation;
  }
  get limitations(): readonly string[] {
    return this.inner.limitations;
  }
  get peakConcurrency(): number {
    return this.peak;
  }

  async run(spec: SandboxSpec): Promise<Result<SandboxRun, SandboxError>> {
    if (this.active >= this.maxConcurrent) await new Promise<void>((resolve) => this.waiting.push(resolve));
    else this.active++;
    this.peak = Math.max(this.peak, this.active);
    try {
      return await this.inner.run(spec);
    } finally {
      const next = this.waiting.shift();
      if (next) next();
      else this.active--;
    }
  }
}
