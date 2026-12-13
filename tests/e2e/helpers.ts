import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { BUILDS, launch, readGeneratedEnv } from "../../apps/demo-app/src/launch";

export const generated = readGeneratedEnv();
export const CONTROL_PLANE = (generated.IMMUNE_CONTROL_PLANE_URL ?? "http://localhost:4100").replace(/\/$/, "");
export const APP_ID = generated.IMMUNE_APP_ID ?? "";
export const UNPROTECTED = { app: "http://127.0.0.1:4201", control: "http://127.0.0.1:4211" };
export const PROTECTED = { app: "http://127.0.0.1:4202", control: "http://127.0.0.1:4212" };
export const MCP_URL = "http://127.0.0.1:4300/mcp";

export interface ApiResponse {
  status: number;
  json: unknown;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function field(value: unknown, path: string): unknown {
  let current: unknown = value;
  for (const part of path.split(".")) {
    if (Array.isArray(current)) current = current[Number(part)];
    else if (isRecord(current)) current = current[part];
    else return undefined;
  }
  return current;
}

export function items(value: unknown): Record<string, unknown>[] {
  const list = field(value, "items");
  return Array.isArray(list) ? list.filter(isRecord) : [];
}

export async function http(url: string, method = "GET", body?: unknown, token?: string): Promise<ApiResponse> {
  try {
    const response = await fetch(url, {
      method,
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(30_000),
    });
    const text = await response.text();
    try {
      return { status: response.status, json: JSON.parse(text) };
    } catch {
      return { status: response.status, json: text };
    }
  } catch {
    return { status: 0, json: null };
  }
}

export function api(method: string, path: string, body?: unknown, token = generated.IMMUNE_USER_TOKEN): Promise<ApiResponse> {
  return http(`${CONTROL_PLANE}${path}`, method, body, token);
}

export function demo(instance: { control: string }, path: string, body?: unknown): Promise<ApiResponse> {
  return http(`${instance.control}${path}`, path.endsWith("/status") ? "GET" : "POST", body);
}

export type Need = "control-plane" | "seed" | "unprotected-app" | "protected-app" | "registered-agent" | "mcp";

/** Returns the reason the suite cannot run, or null. Never fakes a dependency. */
export async function missing(needs: Need[]): Promise<string | null> {
  for (const need of needs) {
    if (need === "control-plane" && (await http(`${CONTROL_PLANE}/healthz`)).status !== 200) return `waits on stream D: control plane not answering at ${CONTROL_PLANE}/healthz (pnpm infra:up && pnpm --filter @immune/control-plane start)`;
    if (need === "seed" && !(generated.IMMUNE_USER_TOKEN && APP_ID)) return "waits on stream D: .env.generated without IMMUNE_USER_TOKEN / IMMUNE_APP_ID (pnpm seed)";
    if (need === "unprotected-app" && (await http(`${UNPROTECTED.control}/__demo/status`)).status !== 200) return "Ledgerly :4201 is not running (pnpm --filter @immune/demo-app start)";
    if (need === "protected-app" && (await http(`${PROTECTED.control}/__demo/status`)).status !== 200) return "Ledgerly :4202 is not running (pnpm --filter @immune/demo-app start)";
    if (need === "registered-agent" && field((await http(`${PROTECTED.control}/__demo/status`)).json, "immune.agent.registered") !== true) return "waits on streams A+D: the agent on :4202 is not registered with the control plane (start the control plane, then restart the demo app)";
    if (need === "mcp" && (await http(MCP_URL, "POST", {})).status === 0) return `waits on stream E: MCP server not listening at ${MCP_URL} (pnpm --filter @immune/mcp-server start)`;
  }
  return null;
}

export async function eventually<T>(read: () => Promise<T>, accept: (value: T) => boolean, timeoutMs = 20_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last = await read();
  while (!accept(last) && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 400));
    last = await read();
  }
  return last;
}

/** submit → approve (bound action hash) → enforce, then wait until the live agent reports the bundle active. */
export async function approveAndEnforce(policyId: string): Promise<{ bundleRevision: number; distribution: unknown }> {
  const submitted = await api("POST", `/v1/policies/${policyId}/submit`, { note: "e2e" });
  const approvalId = field(submitted.json, "approval.id");
  if (typeof approvalId === "string") {
    const approved = await api("POST", `/v1/approvals/${approvalId}/approve`, { actionHash: field(submitted.json, "approval.actionHash"), comment: "e2e approval" });
    if (approved.status !== 200) throw new Error(`approval failed: ${approved.status} ${JSON.stringify(approved.json)}`);
  }
  const current = await api("GET", `/v1/policies/${policyId}`);
  let revision = 0;
  if (field(current.json, "status") !== "ENFORCING") {
    const enforced = await api("POST", `/v1/policies/${policyId}/enforce`);
    if (enforced.status !== 200) throw new Error(`enforce failed: ${enforced.status} ${JSON.stringify(enforced.json)}`);
    revision = Number(field(enforced.json, "bundleRevision"));
  }
  if (!revision) revision = Number(field(items((await api("GET", `/v1/policy-bundles?applicationId=${APP_ID}`)).json)[0], "revision"));
  const bundle = await eventually(
    () => api("GET", `/v1/policy-bundles/${revision}?applicationId=${APP_ID}`),
    (response) => ["active", "enforcement-verified"].includes(String(field(response.json, "distribution.state"))),
    // An instance replaced moments ago still counts as live for 90 s and never acknowledges the new bundle.
    120_000,
  );
  return { bundleRevision: revision, distribution: field(bundle.json, "distribution") };
}

/** Vitest 2 `ctx.skip()` takes no note; the reason goes to stderr so a skipped step always says what it waits on. */
export function skipBecause(ctx: { skip: () => void; task: { name: string } }, reason: string): void {
  process.stderr.write(`SKIPPED "${ctx.task.name}": ${reason}\n`);
  ctx.skip();
}

const run = promisify(execFile);

async function listenerPids(port: number): Promise<number[]> {
  try {
    const { stdout } = await run("lsof", ["-ti", `tcp:${port}`, "-sTCP:LISTEN"]);
    return stdout.split("\n").map(Number).filter((pid) => pid > 0);
  } catch {
    return [];
  }
}

/**
 * Replaces the protected Ledgerly instance (:4202) with the requested build, the way a deploy would: the old process is
 * stopped and a new one boots with its own deployment id and registers its agent. The new process outlives the suite.
 */
export async function restartProtected(build: keyof typeof BUILDS): Promise<void> {
  for (const pid of await listenerPids(4202)) process.kill(pid, "SIGTERM");
  await eventually(() => listenerPids(4202), (pids) => pids.length === 0, 10_000);
  launch({ variant: "protected", fixed: build === "fixed", stdio: "ignore" }).unref();
  const status = await eventually(
    () => demo(PROTECTED, "/__demo/status"),
    (r) => field(r.json, "app.deploymentId") === BUILDS[build].deploymentId && field(r.json, "immune.agent.registered") === true,
    30_000,
  );
  if (field(status.json, "immune.agent.registered") !== true) throw new Error(`protected instance did not come back as ${BUILDS[build].deploymentId}: ${JSON.stringify(status.json)}`);
}
