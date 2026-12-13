import { createHmac } from "node:crypto";
import { codeInventoryPath } from "@immune/repo-inventory/contract";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { SecurityEvent } from "../src/events";
import { createHarness, type Harness } from "./harness";

const WINDOW_MS = 5 * 60 * 1000;
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

let h: Harness;
let t0: number;
let seq = 0;
const events: SecurityEvent[] = [];

beforeAll(async () => {
  h = await createHarness();
  // The bus fans out through the shared Redis: other suites and a running stack publish on it too.
  h.cp.ctx.events.subscribe((e) => {
    if (e.tenantId === h.a.IMMUNE_TENANT_ID) events.push(e);
  });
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
}

/** One record in the shape Vercel delivers; `path` may carry a query string, as `proxy.path` does. */
function record(window: number, offset: number, hit: Hit) {
  const timestamp = t0 + window * WINDOW_MS + (offset % 290) * 1000;
  const id = `req_${++seq}`;
  return { id, source: "lambda", timestamp, requestId: id, proxy: { timestamp, method: hit.method ?? "GET", host: "shop.example", path: hit.path, userAgent: [CHROME], statusCode: hit.status ?? 200, clientIp: hit.ip, region: "gru1" } };
}

const PATHS = ["/api/products", "/api/invoices/1001", "/api/health"];
/** 60 ordinary requests from 20 clients in 20 networks, every path answered 200. */
const ordinary = (window: number) => Array.from({ length: 60 }, (_, i) => record(window, i, { ip: `190.0.${i % 20}.${(i % 20) + 1}`, path: PATHS[i % 3] ?? "/" }));

interface Drain {
  id: string;
  secret: string;
  path: string;
}
async function createDrain(token = user(), applicationId = app()): Promise<Drain> {
  const res = await h.call(token, "POST", "/v1/integrations/vercel/log-drains", { applicationId });
  if (res.status !== 201) throw new Error(`create drain: ${res.status} ${JSON.stringify(res.body)}`);
  return { id: res.body.drain.id, secret: res.body.secret, path: new URL(res.body.ingestUrl).pathname };
}
const post = (drain: Drain, records: unknown[]) => {
  const body = records.map((r) => JSON.stringify(r)).join("\n");
  return h.call(null, "POST", drain.path, body, { "content-type": "application/x-ndjson", "x-vercel-signature": createHmac("sha1", drain.secret).update(body).digest("hex") });
};
const funnel = (drain: Drain, token = user(), query = "") => h.call(token, "GET", `/v1/integrations/vercel/log-drains/${drain.id}/funnel${query}`);

describe("traffic funnel on a log drain", () => {
  let drain: Drain;

  it("starts empty and says which rules this source can never trigger", async () => {
    drain = await createDrain();
    const res = await funnel(drain);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ drainId: drain.id, applicationId: app(), provider: "vercel", readable: true, cumulative: { total: 0, reviewRate: 0 }, recent: { windows: 0, from: null, to: null, total: 0 }, windows: [], profile: null, review: [] });
    expect(res.body.inactive.map((r: { rule: string }) => r.rule)).toEqual(["unusual-content-type", "unusual-body-size"]);
  });

  it("with no manifest, learns the profile from the logs: unknown routes go to review until they are known", async () => {
    events.length = 0;
    const first = await post(drain, ordinary(0));
    expect(first.status).toBe(202);
    expect(first.body.funnel).toEqual({ profile: { source: "learned", coverage: "partial", endpoints: 0, observed: 0 }, summary: { total: 60, stage1: { blocked: 0, byRule: {} }, stage2: { allowed: 0, flagged: 0, byReason: {} }, stage3: { review: 60, byReason: { "rare-route": 60 } }, reviewRate: 1 } });

    const second = await post(drain, [
      ...ordinary(1),
      record(1, 100, { ip: "190.0.3.9", path: "/api/exports/latest" }),
      record(1, 101, { ip: "203.0.113.7", path: "/.env", status: 404 }),
      record(1, 102, { ip: "203.0.113.8", path: "/api/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--" }),
      record(1, 103, { ip: "203.0.113.9", path: "/api/nothing-here", status: 404 }),
    ]);
    expect(second.body.funnel.profile).toEqual({ source: "learned", coverage: "partial", endpoints: 3, observed: 60 });
    const { summary } = second.body.funnel;
    expect(summary).toMatchObject({ total: 64, stage1: { blocked: 2 }, stage2: { allowed: 60, flagged: 1, byReason: { "unknown-endpoint": 1 } }, stage3: { review: 1, byReason: { "rare-route": 1 } }, reviewRate: 1 / 64 });
    // The injection is in the query string, which the drain parser keeps apart from the path.
    expect(Object.values(summary.stage1.byRule as Record<string, number>).reduce((a, b) => a + b, 0)).toBe(2);

    // Events fan out through Redis, so the second one may land a moment after the response.
    await vi.waitFor(() => expect(events.filter((e) => e.type === "log-drain.batch")).toHaveLength(2));
    const batches = events.filter((e) => e.type === "log-drain.batch");
    expect(batches[1]?.data).toMatchObject({ drainId: drain.id, provider: "vercel", funnel: { profile: { source: "learned" }, summary: { total: 64, stage3: { review: 1 } } } });

    const res = await funnel(drain);
    expect(res.body.cumulative).toMatchObject({ total: 124, stage1: { blocked: 2 }, stage2: { allowed: 60, flagged: 1 }, stage3: { review: 61, byReason: { "rare-route": 61 } }, reviewRate: 61 / 124 });
    expect(res.body.recent).toMatchObject({ windowSeconds: 300, windows: 2, from: t0, to: t0 + 2 * WINDOW_MS, total: 124, stage3: { review: 61 } });
    expect(res.body.windows).toEqual([expect.objectContaining({ start: t0, end: t0 + WINDOW_MS, total: 60, reviewRate: 1 }), expect.objectContaining({ start: t0 + WINDOW_MS, total: 64, stage3: { review: 1, byReason: { "rare-route": 1 } } })]);
    expect(res.body.profile).toEqual({ source: "learned", coverage: "partial", endpoints: 3, observed: 60 });
    expect(res.body.review).toHaveLength(20);
    expect(res.body.review[0]).toMatchObject({ method: "GET", path: "/api/exports/latest", status: 200, network: "190.0.3.0/24", reason: "rare-route" });
    expect(res.body.review[0].detail.length).toBeGreaterThan(0);
    // Review samples name the /24, never the client address.
    expect(JSON.stringify(res.body)).not.toMatch(/\d+\.\d+\.\d+\.(?!0\/24)\d+/);
    expect((await funnel(drain, user(), "?limit=3")).body.review).toHaveLength(3);
    expect((await funnel(drain, user(), "?limit=0")).status).toBe(400);
  });

  it("with a published manifest, classifies against the code: wrong methods and undeclared routes are flagged, not reviewed", async () => {
    const manifest = {
      schemaVersion: 1,
      endpoints: [["GET", "/api/products"], ["GET", "/api/invoices/:id"], ["POST", "/api/login"], ["GET", "/api/health"]].map(([method, route]) => ({ method, route, source: { file: "api/index.js", line: 1 }, framework: "vercel-functions", bodyKinds: ["none"], auth: "unknown", confidence: "medium" })),
      unresolved: [],
      stats: { filesScanned: 4, filesSkipped: 0, truncated: false },
    };
    const published = await h.call(h.a.IMMUNE_API_KEY, "POST", codeInventoryPath(app()), { commit: "0123456789ab", ref: "refs/heads/main", repository: "acme/shop", generatedAt: new Date(h.clock.now).toISOString(), manifest });
    expect(published.status).toBe(201);

    const res = await post(drain, [
      ...ordinary(2),
      record(2, 100, { ip: "190.0.4.9", path: "/api/invoices/inv_1001" }),
      record(2, 101, { ip: "190.0.4.9", method: "HEAD", path: "/api/products" }),
      record(2, 102, { ip: "190.0.5.9", method: "DELETE", path: "/api/products", status: 405 }),
      record(2, 103, { ip: "190.0.6.9", path: "/api/exports/latest" }),
      record(2, 104, { ip: "190.0.7.9", method: "POST", path: "/api/login", status: 401 }),
    ]);
    expect(res.status).toBe(202);
    expect(res.body.funnel.profile).toEqual({ source: "code", coverage: "complete", endpoints: 4, commit: "0123456789ab", repository: "acme/shop" });
    // The route that was only "rare" for a learned profile is outside a complete manifest: flagged at floor 2, nothing to review.
    expect(res.body.funnel.summary).toEqual({ total: 65, stage1: { blocked: 0, byRule: {} }, stage2: { allowed: 63, flagged: 2, byReason: { "unexpected-method": 1, "unknown-endpoint": 1 } }, stage3: { review: 0, byReason: {} }, reviewRate: 0 });

    const view = await funnel(drain);
    expect(view.body.profile).toMatchObject({ source: "code", coverage: "complete", commit: "0123456789ab" });
    expect(view.body.inactive.map((r: { stage: number; rule: string }) => `${r.stage}:${r.rule}`)).toEqual(["3:unusual-content-type", "3:unusual-body-size", "3:rare-route"]);
    expect(view.body.cumulative).toMatchObject({ total: 189, stage2: { allowed: 123, flagged: 3 }, stage3: { review: 61 } });
    expect(view.body.windows).toHaveLength(3);

    // A truncated scan is not the whole application: an undeclared route goes back to review.
    const partial = await h.call(h.a.IMMUNE_API_KEY, "POST", codeInventoryPath(app()), { commit: "0123456789ac", ref: "refs/heads/main", repository: "acme/shop", generatedAt: new Date(h.clock.now + 1000).toISOString(), manifest: { ...manifest, stats: { filesScanned: 4, filesSkipped: 9, truncated: true } } });
    expect(partial.status).toBe(201);
    const after = await post(drain, [record(3, 0, { ip: "190.0.8.9", path: "/api/exports/latest" })]);
    expect(after.body.funnel).toMatchObject({ profile: { source: "code", coverage: "partial" }, summary: { stage3: { review: 1, byReason: { "rare-route": 1 } } } });
  });

  it("classifies only: no policy and no proposal comes out of the funnel", async () => {
    const list = await h.call(user(), "GET", `/v1/policies?applicationId=${app()}&limit=200`);
    // The only policies are the method drafts of the published manifest.
    expect(list.body.items.every((p: { source: { ref?: string } }) => p.source.ref?.startsWith("code-inventory:"))).toBe(true);
    expect((await h.call(user(), "GET", "/v1/integrations/vercel/log-drains/proposals")).body.items).toEqual([]);
  });

  it("answers 404 across tenants, for a removed drain and under the other provider's path", async () => {
    expect((await funnel(drain, h.b.IMMUNE_USER_TOKEN)).status).toBe(404);
    expect((await h.call(user(), "GET", `/v1/integrations/datadog/log-sources/${drain.id}/funnel`)).status).toBe(404);
    expect((await h.call(user(), "GET", "/v1/integrations/vercel/log-drains/drn_missing/funnel")).status).toBe(404);
    expect((await h.call(null, "GET", `/v1/integrations/vercel/log-drains/${drain.id}/funnel`)).status).toBe(401);
    expect((await h.call(user(), "DELETE", `/v1/integrations/vercel/log-drains/${drain.id}`)).status).toBe(204);
    expect((await funnel(drain)).status).toBe(404);
  });
});
