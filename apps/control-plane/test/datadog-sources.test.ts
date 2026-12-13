import { logDrains } from "@immune/db/schema";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { SecurityEvent } from "../src/events";
import { pullLogSources } from "../src/services/datadog-sources";
import { closeIdleDrainWindows } from "../src/services/log-drains";
import { createHarness, type Harness } from "./harness";

const API_KEY = "0123456789abcdef0123456789abcdef";
const APP_KEY = "fedcba9876543210fedcba9876543210fedcba98";
const WINDOW_MS = 5 * 60 * 1000;
const MARGIN_MS = 60_000;
const OVERLAP_MS = 120_000;
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const SQLMAP = "sqlmap/1.8.4#stable (https://sqlmap.org)";

interface Call {
  url: string;
  headers: Record<string, string>;
  from: number;
  to: number;
  query: string;
  limit: number;
}
interface Stored {
  id: string;
  timestamp: number;
  event: unknown;
}

/** Stand-in for Datadog's log search: answers from `store` by the requested time range, or with `fail` when set. */
const datadog = {
  calls: [] as Call[],
  store: [] as Stored[],
  fail: null as { status: number; headers?: Record<string, string>; body?: unknown } | null,
  seq: 0,
  add(fields: { timestamp: number; ip: string; method?: string; path?: string; status?: number; userAgent?: string; id?: string | null }) {
    const id = fields.id === undefined ? `evt-${++this.seq}` : fields.id;
    const event = {
      ...(id === null ? {} : { id }),
      type: "log",
      attributes: { timestamp: new Date(fields.timestamp).toISOString(), service: "web", attributes: { http: { method: fields.method ?? "GET", url_details: { path: fields.path ?? "/" }, status_code: fields.status ?? 200, useragent: fields.userAgent ?? CHROME }, network: { client: { ip: fields.ip } } } },
    };
    this.store.push({ id: id ?? "", timestamp: fields.timestamp, event });
  },
  fetch: (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (!/^https:\/\/api\.[a-z0-9.]*datadoghq\.(com|eu)\/api\/v2\/logs\/events\/search$/.test(url)) throw new Error(`unexpected outbound request to ${url}`);
    const headers = Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]));
    const body = JSON.parse(String(init?.body)) as { filter: { query: string; from: string; to: string }; page?: { limit?: number; cursor?: string } };
    const call: Call = { url, headers, from: Date.parse(body.filter.from), to: Date.parse(body.filter.to), query: body.filter.query, limit: body.page?.limit ?? 0 };
    datadog.calls.push(call);
    const json = (value: unknown, status = 200, extra: Record<string, string> = {}) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json", ...extra } });
    if (datadog.fail) return json(datadog.fail.body ?? { errors: ["Forbidden"] }, datadog.fail.status, datadog.fail.headers);
    if (headers["dd-api-key"] !== API_KEY || headers["dd-application-key"] !== APP_KEY) return json({ errors: ["Forbidden"] }, 403);
    const matching = datadog.store.filter((e) => e.timestamp >= call.from && e.timestamp < call.to).sort((a, b) => a.timestamp - b.timestamp).map((e) => e.event);
    const offset = Number(body.page?.cursor ?? 0);
    const end = offset + (call.limit || 10);
    return json({ data: matching.slice(offset, end), meta: { status: "done", page: end < matching.length ? { after: String(end) } : {} }, links: {} });
  }) as typeof fetch,
};

let h: Harness;
const events: SecurityEvent[] = [];

beforeAll(async () => {
  h = await createHarness({ externalFetch: datadog.fetch });
  h.cp.ctx.events.subscribe((e) => {
    if (e.tenantId === h.a.IMMUNE_TENANT_ID) events.push(e);
  });
});
afterAll(async () => {
  await h.close();
});

const user = () => h.a.IMMUNE_USER_TOKEN;
const app = () => h.a.IMMUNE_APP_ID;
const input = (over: Record<string, unknown> = {}) => ({ applicationId: app(), site: "datadoghq.com", apiKey: API_KEY, applicationKey: APP_KEY, query: "service:web @http.method:*", ...over });
const sources = async (token = user()) => (await h.call(token, "GET", "/v1/integrations/datadog/log-sources")).body.items as { id: string; pull: Record<string, unknown>; counters: Record<string, number> }[];
const source = async (id: string) => {
  const found = (await sources()).find((s) => s.id === id);
  if (!found) throw new Error(`source ${id} is not listed`);
  return found;
};
const row = async (id: string) => (await h.db.db.select().from(logDrains).where(eq(logDrains.id, id)))[0];

describe("datadog log source registration", () => {
  it("checks the keys against Datadog before storing them, and never shows them again", async () => {
    events.length = 0;
    const created = await h.call(user(), "POST", "/v1/integrations/datadog/log-sources", input({ label: "prod logs", lookbackMinutes: 30, detector: { windowSeconds: 300 } }));
    expect(created.status).toBe(201);
    expect(created.body.probe).toEqual({ status: "ok", detail: null });
    expect(created.body.source).toMatchObject({ applicationId: app(), provider: "datadog", mode: "pull", label: "prod logs", datadog: { site: "datadoghq.com", query: "service:web @http.method:*", indexes: [] }, counters: { batches: 0, entriesAccepted: 0 }, detector: { windowSeconds: 300 }, pull: { status: "never-run", intervalSeconds: 60, cursor: h.clock.now - 30 * 60_000, nextPullAt: h.clock.now, lastPullAt: null, consecutiveFailures: 0, lastError: null, lastRun: null } });
    expect(created.body.source.ingestUrl).toBeUndefined();
    // The probe asked for one event of the last minute with the keys in headers, on the site's own host.
    expect(datadog.calls).toHaveLength(1);
    expect(datadog.calls[0]).toMatchObject({ url: "https://api.datadoghq.com/api/v2/logs/events/search", limit: 1, to: h.clock.now, from: h.clock.now - 60_000 });

    const stored = await row(created.body.source.id);
    expect(stored).toMatchObject({ provider: "datadog", secret: "", credentials: { apiKey: API_KEY, applicationKey: APP_KEY } });
    const listed = await h.call(user(), "GET", `/v1/integrations/datadog/log-sources?applicationId=${app()}`);
    expect(listed.body.items.map((s: { id: string }) => s.id)).toEqual([created.body.source.id]);
    const trail = await h.call(user(), "GET", "/v1/audit?action=log-source.create&limit=10");
    expect(trail.body.items[0]).toMatchObject({ resourceId: created.body.source.id, detail: { provider: "datadog", site: "datadoghq.com" } });
    for (const exposed of [created.body, listed.body, trail.body, events]) {
      expect(JSON.stringify(exposed)).not.toContain(API_KEY);
      expect(JSON.stringify(exposed)).not.toContain(APP_KEY);
    }
    // A pull source is not a Vercel drain: it is absent from that list and has no ingest endpoint.
    expect((await h.call(user(), "GET", "/v1/integrations/vercel/log-drains")).body.items).toEqual([]);
    expect((await h.call(null, "POST", `/v1/integrations/vercel/log-drain/${created.body.source.id}`, "{}", { "content-type": "application/x-ndjson", "x-vercel-signature": "0".repeat(40) })).status).toBe(404);
    expect((await h.call(user(), "DELETE", `/v1/integrations/vercel/log-drains/${created.body.source.id}`)).status).toBe(404);
    expect((await h.call(user(), "DELETE", `/v1/integrations/datadog/log-sources/${created.body.source.id}`)).status).toBe(204);
    expect(await row(created.body.source.id)).toMatchObject({ credentials: null, pullState: null, nextPullAt: null });
    expect(await sources()).toEqual([]);
  });

  it("refuses keys Datadog rejects, an unknown site and malformed input, storing nothing", async () => {
    const before = datadog.calls.length;
    const rejected = await h.call(user(), "POST", "/v1/integrations/datadog/log-sources", input({ applicationKey: "f".repeat(40) }));
    expect(rejected.status).toBe(400);
    expect(rejected.body.error.message).toContain("Datadog refused the search (HTTP 403)");
    expect(JSON.stringify(rejected.body)).not.toContain("f".repeat(40));
    expect(datadog.calls.length).toBe(before + 1);
    for (const bad of [{ site: "datadoghq.com.evil.example" }, { site: "localhost:8080" }, { apiKey: "short" }, { apiKey: `${API_KEY}\r\nx-injected: 1` }, { query: "" }, { lookbackMinutes: 100_000 }, { pullIntervalSeconds: 1 }, { detector: { proposeKinds: ["asn"] } }, { unknown: true }]) {
      expect((await h.call(user(), "POST", "/v1/integrations/datadog/log-sources", input(bad))).status, JSON.stringify(bad)).toBe(400);
    }
    // None of the malformed inputs reached Datadog.
    expect(datadog.calls.length).toBe(before + 1);
    expect((await h.call(user(), "POST", "/v1/integrations/datadog/log-sources", input({ applicationId: h.b.IMMUNE_APP_ID }))).status).toBe(404);
    expect((await h.call(h.a.IMMUNE_MCP_TOKEN, "POST", "/v1/integrations/datadog/log-sources", input())).status).toBe(403);
    expect((await h.call(null, "POST", "/v1/integrations/datadog/log-sources", input())).status).toBe(401);
    expect(await sources()).toEqual([]);

    // A rate limit during the probe is not a refusal: the source is registered and the pull job takes over.
    datadog.fail = { status: 429, headers: { "x-ratelimit-reset": "5" }, body: { errors: ["Too many requests"] } };
    const unverified = await h.call(user(), "POST", "/v1/integrations/datadog/log-sources", input());
    datadog.fail = null;
    expect(unverified.status).toBe(201);
    expect(unverified.body.probe.status).toBe("unverified");
    expect((await h.call(user(), "DELETE", `/v1/integrations/datadog/log-sources/${unverified.body.source.id}`)).status).toBe(204);
  });
});

describe("datadog log source pull", () => {
  let id: string;
  let start: number;

  it("pulls from its cursor to now minus the indexing margin and feeds the detector, the funnel and the batch event", async () => {
    const created = await h.call(user(), "POST", "/v1/integrations/datadog/log-sources", input({ lookbackMinutes: 10 }));
    id = created.body.source.id;
    start = h.clock.now;
    datadog.calls.length = 0;
    events.length = 0;
    for (let i = 0; i < 30; i++) datadog.add({ timestamp: start - 9 * 60_000 + i * 16_000, ip: `190.0.${i % 6}.${i + 1}`, path: i % 2 === 0 ? "/api/products" : "/api/health" });
    // Inside the indexing margin: not asked for yet.
    datadog.add({ timestamp: start - 20_000, ip: "190.0.9.9", path: "/api/products" });
    datadog.add({ timestamp: start - 8 * 60_000, ip: "not-an-ip", path: "/api/products" });

    expect(await pullLogSources(h.cp.ctx)).toEqual({ due: 1, pulled: 1, empty: 0, failed: 0, skipped: 0, entries: 30 });
    expect(datadog.calls).toHaveLength(1);
    expect(datadog.calls[0]).toMatchObject({ from: start - 10 * 60_000 - OVERLAP_MS, to: start - MARGIN_MS, query: "service:web @http.method:*", headers: { "dd-api-key": API_KEY, "dd-application-key": APP_KEY } });
    const view = await source(id);
    expect(view.counters).toMatchObject({ batches: 1, entriesReceived: 31, entriesAccepted: 30, entriesSkipped: 1 });
    expect(view.pull).toMatchObject({ status: "ok", cursor: start - MARGIN_MS, nextPullAt: start + 60_000, lastPullAt: start, consecutiveFailures: 0, lastError: null, lastRun: { from: start - 10 * 60_000 - OVERLAP_MS, to: start - MARGIN_MS, events: 31, accepted: 30, duplicates: 0, truncated: null } });

    await vi.waitFor(() => expect(events.filter((e) => e.type === "log-drain.batch")).toHaveLength(1));
    const [batch] = events.filter((e) => e.type === "log-drain.batch");
    expect(batch?.data).toMatchObject({ drainId: id, provider: "datadog", format: "datadog-search", received: 31, accepted: 30, skipped: 1, funnel: { profile: { source: "learned" }, summary: { total: 30 } } });
    const funnel = await h.call(user(), "GET", `/v1/integrations/datadog/log-sources/${id}/funnel`);
    expect(funnel.status).toBe(200);
    expect(funnel.body).toMatchObject({ provider: "datadog", cumulative: { total: 30 } });
    // This source delivers no query string: the response says so instead of showing a clean zero.
    expect(funnel.body.inactive.map((r: { stage: number; rule: string }) => `${r.stage}:${r.rule}`)).toEqual(["1:static signatures on the query string", "3:unusual-content-type", "3:unusual-body-size"]);
    expect(JSON.stringify([view, batch, funnel.body])).not.toContain(API_KEY);
    expect(JSON.stringify([view, batch, funnel.body])).not.toContain(APP_KEY);
  });

  it("is idempotent: not due before its interval, and events of the overlap are counted once", async () => {
    datadog.calls.length = 0;
    expect(await pullLogSources(h.cp.ctx)).toEqual({ due: 0, pulled: 0, empty: 0, failed: 0, skipped: 0, entries: 0 });
    expect(datadog.calls).toHaveLength(0);

    h.clock.now = start + 60_000;
    // Indexed late: older than the cursor, inside the overlap. One with an id, one without.
    datadog.add({ timestamp: start - MARGIN_MS - 30_000, ip: "190.0.7.7", path: "/api/late" });
    datadog.add({ timestamp: start - MARGIN_MS - 31_000, ip: "190.0.7.8", path: "/api/late", id: null });
    datadog.add({ timestamp: start - MARGIN_MS + 5_000, ip: "190.0.7.9", path: "/api/products" });
    expect(await pullLogSources(h.cp.ctx)).toMatchObject({ due: 1, pulled: 1, entries: 3 });
    expect(datadog.calls[0]).toMatchObject({ from: start - MARGIN_MS - OVERLAP_MS, to: start });
    let view = await source(id);
    // Seven events of the first pull came back in the overlap and were not counted again. The one without an id cannot be
    // told from an event already counted, so it is left out; the one that was inside the indexing margin arrives now.
    expect(view.pull).toMatchObject({ status: "ok", cursor: start, lastRun: { events: 11, accepted: 3, duplicates: 7, lateWithoutId: 1 } });
    expect(view.counters).toMatchObject({ batches: 2, entriesReceived: 34, entriesAccepted: 33, entriesSkipped: 1 });

    // Nothing new: the cursor moves on, no batch is counted and no event is published.
    events.length = 0;
    h.clock.now = start + 10 * 60_000;
    expect(await pullLogSources(h.cp.ctx)).toMatchObject({ due: 1, pulled: 0, empty: 1 });
    view = await source(id);
    // The overlap still returns what the last run processed; all of it is recognised.
    expect(view.pull).toMatchObject({ cursor: start + 9 * 60_000, lastRun: { events: 7, accepted: 0, duplicates: 6, lateWithoutId: 1 } });
    expect(view.counters).toMatchObject({ batches: 2, entriesAccepted: 33 });
    expect(events.filter((e) => e.type === "log-drain.batch")).toEqual([]);
  });

  it("keeps its cursor on 429 and 5xx, backs off, shows the error, and recovers without losing events", async () => {
    const cursor = start + 9 * 60_000;
    h.clock.now = start + 11 * 60_000;
    datadog.add({ timestamp: start + 9 * 60_000 + 30_000, ip: "190.0.8.1", path: "/api/products" });
    datadog.fail = { status: 429, headers: { "x-ratelimit-reset": "45" }, body: { errors: ["Too many requests"] } };
    datadog.calls.length = 0;
    expect(await pullLogSources(h.cp.ctx)).toMatchObject({ due: 1, failed: 1, entries: 0 });
    // One attempt: the job reschedules instead of sleeping.
    expect(datadog.calls).toHaveLength(1);
    let view = await source(id);
    expect(view.pull).toMatchObject({ status: "rate-limited", cursor, consecutiveFailures: 1, nextPullAt: h.clock.now + 45_000, lastError: { code: "rate_limited", status: 429, at: h.clock.now } });
    expect(await pullLogSources(h.cp.ctx)).toMatchObject({ due: 0 });

    h.clock.now += 45_000;
    datadog.fail = { status: 503, body: { errors: [`upstream failure for key ${API_KEY}`] } };
    expect(await pullLogSources(h.cp.ctx)).toMatchObject({ due: 1, failed: 1 });
    view = await source(id);
    expect(view.pull).toMatchObject({ status: "error", cursor, consecutiveFailures: 2, nextPullAt: h.clock.now + 240_000, lastError: { code: "http", status: 503 } });
    expect(JSON.stringify(view)).not.toContain(API_KEY);

    datadog.fail = null;
    h.clock.now += 240_000;
    expect(await pullLogSources(h.cp.ctx)).toMatchObject({ due: 1, pulled: 1, failed: 0, entries: 1 });
    view = await source(id);
    expect(view.pull).toMatchObject({ status: "ok", cursor: h.clock.now - MARGIN_MS, consecutiveFailures: 0, lastError: null });
    expect(view.counters).toMatchObject({ batches: 3, entriesAccepted: 34 });
  });

  it("resumes from the last event when a run hits its event cap", async () => {
    const capped = await createHarness({ externalFetch: datadog.fetch, config: { logSources: { pullIntervalMs: 60_000, indexingMarginMs: MARGIN_MS, overlapMs: OVERLAP_MS, maxEventsPerRun: 10, maxBackoffMs: 900_000 } } });
    try {
      capped.clock.now = h.clock.now + 3_600_000;
      const base = capped.clock.now - 5 * 60_000;
      const created = await capped.call(capped.a.IMMUNE_USER_TOKEN, "POST", "/v1/integrations/datadog/log-sources", input({ applicationId: capped.a.IMMUNE_APP_ID, lookbackMinutes: 5 }));
      expect(created.status).toBe(201);
      for (let i = 0; i < 25; i++) datadog.add({ timestamp: base + i * 1000, ip: `190.1.${i % 5}.${i + 1}`, path: "/api/products" });
      const accepted: number[] = [];
      for (let run = 0; run < 4; run++) accepted.push((await pullLogSources(capped.cp.ctx)).entries);
      // Each capped run re-reads the last timestamp it reached; its events are recognised by id.
      expect(accepted.reduce((a, b) => a + b, 0)).toBe(25);
      expect(accepted[0]).toBe(10);
      const [view] = (await capped.call(capped.a.IMMUNE_USER_TOKEN, "GET", "/v1/integrations/datadog/log-sources")).body.items;
      expect(view.counters.entriesAccepted).toBe(25);
      expect(view.pull).toMatchObject({ status: "ok", cursor: capped.clock.now - MARGIN_MS, lastRun: { truncated: null } });
    } finally {
      await capped.close();
    }
  });

  it("turns a scanner seen in pulled logs into the same DRAFT proposals a Vercel drain produces", async () => {
    const fresh = await h.call(user(), "POST", "/v1/integrations/datadog/log-sources", input({ label: "detector", lookbackMinutes: 90, detector: { proposeKinds: ["user-agent"] } }));
    expect(fresh.status).toBe(201);
    const sourceId: string = fresh.body.source.id;
    const first = Math.floor(h.clock.now / WINDOW_MS) * WINDOW_MS - 16 * WINDOW_MS;
    for (let w = 0; w < 14; w++) for (let i = 0; i < 100; i++) datadog.add({ timestamp: first + w * WINDOW_MS + i * 2000, ip: `190.2.${i % 30}.${(i % 100) + 1}`, path: `/productos/${i % 5}`, status: i % 50 === 0 ? 404 : 200 });
    for (let i = 0; i < 150; i++) datadog.add({ timestamp: first + 14 * WINDOW_MS + i * 1000, ip: `198.51.100.${(i % 40) + 1}`, userAgent: SQLMAP, path: i % 2 === 0 ? "/.env" : "/wp-login.php", status: 404 });

    const pulled = await pullLogSources(h.cp.ctx);
    expect(pulled.pulled).toBeGreaterThanOrEqual(1);
    h.clock.now += 121_000;
    await closeIdleDrainWindows(h.cp.ctx);
    const list = (await h.call(user(), "GET", "/v1/integrations/vercel/log-drains/proposals")).body.items.filter((p: { drainId: string }) => p.drainId === sourceId);
    expect(list.map((p: { kind: string; value: string }) => `${p.kind}:${p.value}`)).toEqual(["user-agent:sqlmap"]);
    expect(list[0]).toMatchObject({ suggestedAction: "deny", policy: { status: "DRAFT", action: { type: "deny" }, conditions: { field: "request.userAgent", operator: "contains", value: "sqlmap" } } });
    const policy = (await h.call(user(), "GET", `/v1/policies/${list[0].policyId}`)).body;
    expect(policy.source).toMatchObject({ kind: "behavioral-learning", generatedBy: "deterministic", ref: `log-drain:${sourceId}` });
    // The scanner's requests were blocked at floor 1 of the funnel by their signatures.
    const funnel = await h.call(user(), "GET", `/v1/integrations/datadog/log-sources/${sourceId}/funnel`);
    expect(funnel.body.cumulative.stage1.blocked).toBeGreaterThanOrEqual(150);
  });

  it("keeps sources of one tenant away from another", async () => {
    const other = h.b.IMMUNE_USER_TOKEN;
    expect(await sources(other)).toEqual([]);
    expect((await h.call(other, "GET", `/v1/integrations/datadog/log-sources?applicationId=${app()}`)).body).toEqual({ items: [] });
    expect((await h.call(other, "GET", `/v1/integrations/datadog/log-sources/${id}/funnel`)).status).toBe(404);
    expect((await h.call(other, "DELETE", `/v1/integrations/datadog/log-sources/${id}`)).status).toBe(404);
    expect((await sources()).some((s) => s.id === id)).toBe(true);
  });
});
