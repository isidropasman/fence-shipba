import { createDb, type DbHandle } from "@fence/db";
import { createScratchDatabase } from "@fence/db/migrate";
import { seed, type SeedResult } from "@fence/db/seed";
import type { LlmProvider } from "@fence/ai";
import pino from "pino";
import type { Config } from "../src/core";
import { buildControlPlane, type ControlPlane } from "../src/server";

export interface Harness {
  cp: ControlPlane;
  db: DbHandle;
  a: SeedResult;
  b: SeedResult;
  clock: { now: number };
  // biome-ignore lint/suspicious/noExplicitAny: test-only view of parsed JSON responses; assertions check the shape at each use.
  call(token: string | null, method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", url: string, body?: unknown, headers?: Record<string, string>): Promise<{ status: number; body: any; headers: Record<string, unknown> }>;
  close(): Promise<void>;
}

/** One migrated scratch database per test file, two seeded tenants, the real server driven through inject(). */
export async function createHarness(options: { externalFetch?: typeof fetch; config?: Partial<Config>; llm?: LlmProvider } = {}): Promise<Harness> {
  const scratch = await createScratchDatabase();
  const db = createDb(scratch.url, { max: 4 });
  const a = await seed(db.db, { org: "demo", app: "demo-saas" });
  const b = await seed(db.db, { org: "other", app: "other-app" });
  const clock = { now: Date.now() };
  const cp = await buildControlPlane({
    // Tenant "demo"'s owner is the platform operator; tenant "other"'s owner is an ordinary tenant owner.
    config: { databaseUrl: scratch.url, rateLimitPerMinute: { user: 100_000, agent: 100_000 }, platformOperators: [a.FENCE_PLATFORM_OPERATORS], externalSyncWaitMs: 5000, ...options.config },
    externalFetch: options.externalFetch,
    // Tests never reach a real model: no provider unless the suite passes one.
    llm: options.llm ?? null,
    logger: pino({ level: "silent" }),
    now: () => clock.now,
  });
  await cp.app.ready();
  return {
    cp,
    db,
    a,
    b,
    clock,
    async call(token, method, url, body, headers = {}) {
      const res = await cp.app.inject({ method, url, payload: body === undefined ? undefined : (body as object), headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers } });
      let parsed: unknown = null;
      try {
        parsed = res.body ? JSON.parse(res.body) : null;
      } catch {
        parsed = res.body;
      }
      return { status: res.statusCode, body: parsed, headers: res.headers };
    },
    async close() {
      await cp.close();
      await db.close();
      await scratch.drop();
    },
  };
}

export const proposal = (over: Record<string, unknown> = {}) => ({
  category: "application",
  title: "Block admin export",
  explanation: "Admin export is not used by this application.",
  scope: { routes: ["/admin/export"], methods: ["GET"] },
  action: { type: "deny" },
  evidence: [{ kind: "human", summary: "requested by the security team" }],
  confidence: 0.9,
  suggestedMode: "enforce",
  ...over,
});

export const registerBody = (applicationId: string, instanceId: string) => ({
  applicationId,
  instanceId,
  agentVersion: "0.1.0",
  runtime: { name: "node", version: "22.11.0", platform: "linux", arch: "x64" },
  moduleSystem: "commonjs",
  frameworks: [{ name: "express", version: "4.21.0" }],
  deploymentId: "deploy-1",
  appVersion: "1.0.0",
  dependencies: [
    { name: "express", version: "4.21.0", direct: true },
    { name: "lodash", version: "4.17.20" },
  ],
  capabilities: ["request-hook"],
});

export async function approvedPolicy(h: Harness, over: Record<string, unknown> = {}): Promise<{ id: string; approvalId: string }> {
  const t = h.a.FENCE_USER_TOKEN;
  const created = await h.call(t, "POST", "/v1/policies", { applicationId: h.a.FENCE_APP_ID, proposal: proposal(over) });
  if (created.status !== 201) throw new Error(`create policy: ${created.status} ${JSON.stringify(created.body)}`);
  const id: string = created.body.id;
  const validated = await h.call(t, "POST", `/v1/policies/${id}/validate`);
  if (validated.body?.policy?.status !== "VALIDATED") throw new Error(`validate: ${JSON.stringify(validated.body)}`);
  const submitted = await h.call(t, "POST", `/v1/policies/${id}/submit`, {});
  const approval = submitted.body.approval;
  const approved = await h.call(t, "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: approval.actionHash });
  if (approved.status !== 200) throw new Error(`approve: ${approved.status} ${JSON.stringify(approved.body)}`);
  return { id, approvalId: approval.id };
}

export async function registerAgent(h: Harness, instanceId: string): Promise<string> {
  const res = await h.call(h.a.FENCE_API_KEY, "POST", "/v1/agents/register", registerBody(h.a.FENCE_APP_ID, instanceId));
  if (res.status !== 200) throw new Error(`register: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body.agentId;
}

export const ack = (h: Harness, agentId: string, revision: number, status: string) =>
  h.call(h.a.FENCE_API_KEY, "POST", "/v1/policy-bundles/ack", { agentId, applicationId: h.a.FENCE_APP_ID, revision, status, at: h.clock.now });
