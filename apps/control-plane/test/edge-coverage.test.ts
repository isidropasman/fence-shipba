import { createHmac } from "node:crypto";
import { codeInventoryPath } from "@immune/repo-inventory/contract";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHarness, type Harness } from "./harness";

const WINDOW_MS = 5 * 60 * 1000;
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

let h: Harness;
let t0: number;
let seq = 0;

beforeAll(async () => {
  h = await createHarness();
  t0 = Math.floor(h.clock.now / WINDOW_MS) * WINDOW_MS - 20 * WINDOW_MS;
});
afterAll(async () => {
  await h.close();
});

const user = () => h.a.IMMUNE_USER_TOKEN;
const app = () => h.a.IMMUNE_APP_ID;

interface Hit {
  ip: string;
  method?: string;
  path: string;
  status?: number;
  userAgent?: string;
}

/** One record in the origin access log wire format (packages/log-sources/src/origin.ts). */
function record(window: number, offset: number, hit: Hit) {
  return { ts: t0 + window * WINDOW_MS + (offset % 290) * 1000, ip: hit.ip, method: hit.method ?? "GET", path: hit.path, status: hit.status ?? 200, userAgent: hit.userAgent ?? CHROME, country: "AR", requestId: `ray_${++seq}`, ms: 3 };
}

const PATHS = ["/api/products", "/api/invoices/1001", "/api/health"];
const ordinary = (window: number) => Array.from({ length: 60 }, (_, i) => record(window, i, { ip: `190.0.${i % 20}.${(i % 20) + 1}`, path: PATHS[i % 3] ?? "/" }));

interface Drain {
  id: string;
  secret: string;
  path: string;
}
async function createDrain(provider: "origin" | "vercel", token = user(), applicationId = app()): Promise<Drain> {
  const res = await h.call(token, "POST", `/v1/integrations/${provider}/log-drains`, { applicationId });
  if (res.status !== 201) throw new Error(`create drain: ${res.status} ${JSON.stringify(res.body)}`);
  return { id: res.body.drain.id, secret: res.body.secret, path: new URL(res.body.ingestUrl).pathname };
}
const post = (drain: Drain, records: unknown[]) => {
  const body = records.map((r) => JSON.stringify(r)).join("\n");
  return h.call(null, "POST", drain.path, body, { "content-type": "application/x-ndjson", "x-vercel-signature": createHmac("sha1", drain.secret).update(body).digest("hex") });
};
const gaps = (drain: Drain, token = user(), provider = "origin") => h.call(token, "GET", `/v1/integrations/${provider}/log-drains/${drain.id}/edge-gaps`);

interface Cluster {
  floor: number;
  category: string;
  key: string;
  count: number;
  expectation: string;
  sample: { method: string; path: string; status: number; network: string | null; reason: string; detail: string } | null;
  rule: { kind: string; [k: string]: unknown };
}
const clusterOf = (body: { clusters: Cluster[] }, key: string) => body.clusters.find((c) => c.key === key);

describe("edge gap readout of an origin drain", () => {
  let drain: Drain;

  it("is applicable and empty before any traffic", async () => {
    drain = await createDrain("origin");
    const res = await gaps(drain);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ drainId: drain.id, applicationId: app(), provider: "origin", readable: true, applicable: true, totals: { requests: 0, misses: 0, missRate: 0, edgeShouldHaveBlocked: 0, edgeCannotKnow: 0 }, clusters: [], profile: null });
    expect(res.body.assumption).toMatch(/does not verify/);
  });

  it("counts signatures, app-specific flags and the review queue apart, each with its sample and rule", async () => {
    // No manifest yet: the profile is learned, so the first batch is all rare routes.
    expect((await post(drain, ordinary(0))).status).toBe(202);
    const second = await post(drain, [
      ...ordinary(1),
      record(1, 100, { ip: "203.0.113.7", path: "/.env", status: 404 }),
      record(1, 101, { ip: "203.0.113.8", path: "/api/products", userAgent: "sqlmap/1.7.2#stable (https://sqlmap.org)" }),
      record(1, 102, { ip: "203.0.113.9", path: "/api/nothing-here", status: 404 }),
      record(1, 103, { ip: "190.0.3.9", path: "/api/exports/latest" }),
    ]);
    expect(second.body.funnel.summary).toMatchObject({ total: 64, stage1: { blocked: 2 }, stage2: { allowed: 60, flagged: 1 }, stage3: { review: 1 } });

    const manifest = {
      schemaVersion: 1,
      endpoints: [["GET", "/api/products"], ["GET", "/api/invoices/:id"], ["GET", "/api/health"]].map(([method, route]) => ({ method, route, source: { file: "api/index.js", line: 1 }, framework: "vercel-functions", bodyKinds: ["none"], auth: "unknown", confidence: "medium" })),
      unresolved: [],
      stats: { filesScanned: 3, filesSkipped: 0, truncated: false },
    };
    const published = await h.call(h.a.IMMUNE_API_KEY, "POST", codeInventoryPath(app()), { commit: "0123456789ab", ref: "refs/heads/main", repository: "acme/shop", generatedAt: new Date(h.clock.now).toISOString(), manifest });
    expect(published.status).toBe(201);
    const third = await post(drain, [...ordinary(2), record(2, 100, { ip: "190.0.5.9", method: "DELETE", path: "/api/products", status: 405 }), record(2, 101, { ip: "190.0.6.9", path: "/api/exports/latest" })]);
    expect(third.body.funnel.summary).toMatchObject({ total: 62, stage2: { allowed: 60, flagged: 2, byReason: { "unexpected-method": 1, "unknown-endpoint": 1 } } });

    const res = await gaps(drain);
    expect(res.status).toBe(200);
    expect(res.body.applicable).toBe(true);
    // 2 signatures + 3 floor 2 flags + 61 reviewed, out of 60 + 64 + 62 delivered.
    expect(res.body.totals).toEqual({ requests: 186, misses: 66, missRate: 66 / 186, edgeShouldHaveBlocked: 2, edgeCannotKnow: 64, byFloor: { floor1Signatures: 2, floor1RepeatOffenders: 0, floor2MethodAndRoute: 3, floor3Review: 61 } });
    expect(res.body.clusters.map((c: Cluster) => c.floor)).toEqual([1, 1, 2, 2, 3]);

    const dotfile = clusterOf(res.body, "probe.dotfile");
    expect(dotfile).toMatchObject({ floor: 1, category: "signature", count: 1, expectation: "edge-should-have-blocked", sample: { method: "GET", path: "/.env", status: 404, network: "203.0.113.0/24", reason: "static-signature" }, rule: { kind: "static-signature", id: "probe.dotfile", category: "sensitive-file" } });
    expect(clusterOf(res.body, "scanner.user-agent")).toMatchObject({ floor: 1, count: 1, expectation: "edge-should-have-blocked", sample: { path: "/api/products" }, rule: { kind: "static-signature", id: "scanner.user-agent", targets: ["user-agent"] } });

    const method = clusterOf(res.body, "unexpected-method");
    expect(method).toMatchObject({ floor: 2, category: "method", count: 1, expectation: "edge-cannot-know", sample: { method: "DELETE", path: "/api/products", status: 405 }, rule: { kind: "code-inventory", proposalKind: "method-allowlist", total: 3 } });
    const items = method?.rule.items as { route: string; policyId: string | null; deniedMethods: string[]; matchesSample: boolean }[];
    expect(items[0]).toMatchObject({ route: "/api/products", matchesSample: true });
    expect(items[0]?.deniedMethods).toContain("DELETE");
    expect(items.filter((i) => i.matchesSample)).toHaveLength(1);
    // The rule is the DRAFT the code inventory already proposed, not a new one.
    const policy = await h.call(user(), "GET", `/v1/policies/${items[0]?.policyId}`);
    expect(policy.status).toBe(200);

    expect(clusterOf(res.body, "unknown-endpoint")).toMatchObject({ floor: 2, category: "route", count: 2, expectation: "edge-cannot-know", sample: { path: "/api/exports/latest" }, rule: { kind: "none" } });
    expect(clusterOf(res.body, "rare-route")).toMatchObject({ floor: 3, category: "anomaly", count: 61, expectation: "edge-cannot-know", sample: { path: "/api/exports/latest", network: "190.0.3.0/24", reason: "rare-route" }, rule: { kind: "none" } });

    // Samples name the /24, never the client address.
    expect(JSON.stringify(res.body.clusters)).not.toMatch(/\d+\.\d+\.\d+\.(?!0\/24)\d+/);
    // The readout adds no policy of its own.
    const list = await h.call(user(), "GET", `/v1/policies?applicationId=${app()}&limit=200`);
    expect(list.body.items.every((p: { source: { ref?: string } }) => p.source.ref?.startsWith("code-inventory:"))).toBe(true);
  });

  it("is not applicable to a drain that is not behind an external edge", async () => {
    const vercel = await createDrain("vercel");
    const res = await gaps(vercel, user(), "vercel");
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ drainId: vercel.id, provider: "vercel", applicable: false, totals: null, clusters: [] });
    expect(res.body.reason).toMatch(/not known to be written behind an external edge/);
  });

  it("answers 404 across tenants, under another provider's path and for a removed drain", async () => {
    expect((await gaps(drain, h.b.IMMUNE_USER_TOKEN)).status).toBe(404);
    expect((await gaps(drain, user(), "vercel")).status).toBe(404);
    expect((await h.call(user(), "GET", "/v1/integrations/origin/log-drains/drn_missing/edge-gaps")).status).toBe(404);
    expect((await h.call(null, "GET", `/v1/integrations/origin/log-drains/${drain.id}/edge-gaps`)).status).toBe(401);
    const theirs = await createDrain("origin", h.b.IMMUNE_USER_TOKEN, h.b.IMMUNE_APP_ID);
    expect((await gaps(theirs)).status).toBe(404);
    expect((await gaps(theirs, h.b.IMMUNE_USER_TOKEN)).status).toBe(200);
    expect((await h.call(user(), "DELETE", `/v1/integrations/origin/log-drains/${drain.id}`)).status).toBe(204);
    expect((await gaps(drain)).status).toBe(404);
  });
});
