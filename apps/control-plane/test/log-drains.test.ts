import { createHmac } from "node:crypto";
import { logDrains, policies } from "@immune/db/schema";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SecurityEvent } from "../src/events";
import { closeIdleDrainWindows } from "../src/services/log-drains";
import { type FakeVercel, startFakeVercel } from "./fake-vercel";
import { createHarness, type Harness } from "./harness";

const VERCEL_TOKEN = "vercel-secret-token";
const WINDOW_MS = 5 * 60 * 1000;
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
const GEO = [
  { cidr: "190.0.0.0/8", country: "AR" },
  { cidr: "200.40.0.0/16", country: "UY" },
  { cidr: "198.51.100.0/24", country: "CN" },
];

let h: Harness;
let vercel: FakeVercel;
let t0: number;
let seq = 0;
const events: SecurityEvent[] = [];

beforeAll(async () => {
  vercel = await startFakeVercel(VERCEL_TOKEN, "prj_demo");
  h = await createHarness({ externalFetch: vercel.fetch, config: { logDrain: { maxBodyBytes: 1024 * 1024, maxBatchesPerMinute: 60, idleCloseMs: 120_000, geoRanges: JSON.stringify(GEO), geoRangesFile: null } } });
  // The bus fans out through the shared Redis: other suites and a running stack publish on it too.
  h.cp.ctx.events.subscribe((e) => {
    if (e.tenantId === h.a.IMMUNE_TENANT_ID) events.push(e);
  });
  // Every log window is already over by the harness clock, as it would be for a drain delivering real traffic.
  t0 = Math.floor(h.clock.now / WINDOW_MS) * WINDOW_MS - 100 * WINDOW_MS;
});
afterAll(async () => {
  await h.close();
  await vercel.close();
});

const user = () => h.a.IMMUNE_USER_TOKEN;
const app = () => h.a.IMMUNE_APP_ID;

interface Hit {
  ip: string;
  path?: string;
  status?: number;
  userAgent?: string;
}

/** One record in the shape Vercel delivers (packages/log-drain/src/vercel.ts). */
function record(window: number, offset: number, hit: Hit) {
  const timestamp = t0 + window * WINDOW_MS + (offset % 290) * 1000;
  const id = `req_${++seq}`;
  return { id, source: "lambda", timestamp, requestId: id, proxy: { timestamp, method: "GET", host: "shop.example", path: hit.path ?? "/", userAgent: [hit.userAgent ?? CHROME], statusCode: hit.status ?? 200, clientIp: hit.ip, region: "gru1" } };
}

/** 300 requests: 291 from 30 Argentine /24 networks, 9 from Uruguay. */
function normalWindow(window: number) {
  const records = [];
  for (let i = 0; i < 291; i++) records.push(record(window, i, { ip: `190.0.${i % 30}.${(i % 200) + 1}`, userAgent: i % 3 === 0 ? FIREFOX : CHROME, path: i % 10 === 0 ? "/login" : `/productos/${i % 7}`, status: i % 50 === 0 ? 404 : 200 }));
  for (let i = 0; i < 9; i++) records.push(record(window, 291 + i, { ip: `200.40.1.${i + 1}` }));
  return records;
}

const burst = (window: number, n: number, hit: (i: number) => Hit) => Array.from({ length: n }, (_, i) => record(window, i, hit(i)));
const ndjson = (records: unknown[]) => records.map((r) => JSON.stringify(r)).join("\n");
const sign = (body: string, secret: string) => createHmac("sha1", secret).update(body).digest("hex");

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

const post = (drain: Drain, body: string, signature = sign(body, drain.secret), contentType = "application/x-ndjson") =>
  h.call(null, "POST", drain.path, body, { "content-type": contentType, "x-vercel-signature": signature });

async function warm(drain: Drain, windows: number): Promise<void> {
  for (let w = 0; w < windows; w++) {
    const res = await post(drain, ndjson(normalWindow(w)));
    if (res.status !== 202) throw new Error(`warm window ${w}: ${res.status} ${JSON.stringify(res.body)}`);
  }
}

interface ProposalItem {
  drainId: string;
  kind: string;
  value: string;
  policyId: string;
  evidence: { windowStart: number };
  policy: { status: string };
}
const proposals = async (token = user()): Promise<ProposalItem[]> => (await h.call(token, "GET", "/v1/integrations/vercel/log-drains/proposals")).body.items;
const policyCount = async () => (await h.db.db.select({ id: policies.id }).from(policies).where(eq(policies.tenantId, h.a.IMMUNE_TENANT_ID))).length;

describe("log drain registration", () => {
  it("shows the ingest URL and secret once, lists counters without the secret, and is tenant-scoped", async () => {
    const created = await h.call(user(), "POST", "/v1/integrations/vercel/log-drains", { applicationId: app(), label: "production" });
    expect(created.status).toBe(201);
    expect(created.body.secret.length).toBeGreaterThanOrEqual(32);
    expect(created.body.ingestUrl).toBe(`http://localhost:4100/v1/integrations/vercel/log-drain/${created.body.drain.id}`);
    expect(created.body.drain).toMatchObject({ applicationId: app(), provider: "vercel", label: "production", lastReceivedAt: null, counters: { batches: 0, entriesReceived: 0, entriesAccepted: 0, entriesSkipped: 0, findings: 0 }, baseline: { windowsLearned: 0, windowsRequired: 12 }, detector: { windowSeconds: 300, proposeKinds: ["country", "cidr", "user-agent"] } });

    const listed = await h.call(user(), "GET", `/v1/integrations/vercel/log-drains?applicationId=${app()}`);
    expect(listed.status).toBe(200);
    expect(listed.body.items.map((d: { id: string }) => d.id)).toContain(created.body.drain.id);
    const trail = await h.call(user(), "GET", "/v1/audit?action=log-drain.create&limit=50");
    expect(JSON.stringify([listed.body, trail.body])).not.toContain(created.body.secret);

    // A secret the provider generated can be registered instead of a new one.
    const given = await h.call(user(), "POST", "/v1/integrations/vercel/log-drains", { applicationId: app(), secret: "s".repeat(40) });
    expect(given.body.secret).toBe("s".repeat(40));

    expect((await h.call(user(), "POST", "/v1/integrations/vercel/log-drains", { applicationId: h.b.IMMUNE_APP_ID })).status).toBe(404);
    expect((await h.call(h.a.IMMUNE_MCP_TOKEN, "POST", "/v1/integrations/vercel/log-drains", { applicationId: app() })).status).toBe(403);
    expect((await h.call(null, "POST", "/v1/integrations/vercel/log-drains", { applicationId: app() })).status).toBe(401);
  });
});

describe("log drain ingest authentication and caps", () => {
  it("answers 404 for an unknown drain, one 403 for every signature failure, and stores nothing", async () => {
    const drain = await createDrain();
    const body = ndjson(normalWindow(0));
    const unknown = await post({ ...drain, path: "/v1/integrations/vercel/log-drain/drn_missing" }, body);
    expect(unknown.status).toBe(404);

    const missing = await h.call(null, "POST", drain.path, body, { "content-type": "application/x-ndjson" });
    const wrong = await post(drain, body, sign(body, "another-secret"));
    const malformed = await post(drain, body, "not-hex");
    const tampered = await post(drain, `${body}\n`, sign(body, drain.secret));
    for (const res of [missing, wrong, malformed, tampered]) {
      expect(res.status).toBe(403);
      expect(res.body.error).toMatchObject({ code: "forbidden", message: "invalid drain signature" });
    }
    // A bearer token is not an alternative to the signature.
    expect((await h.call(user(), "POST", drain.path, body, { "content-type": "application/x-ndjson" })).status).toBe(403);

    const [row] = await h.db.db.select().from(logDrains).where(eq(logDrains.id, drain.id));
    expect(row).toMatchObject({ batches: 0, entriesReceived: 0, detectorState: null, lastReceivedAt: null });
  });

  it("verifies the signature over the raw bytes of a JSON array body and counts what it dropped", async () => {
    const drain = await createDrain();
    const records = [...normalWindow(0).slice(0, 10), { source: "build", timestamp: t0, message: "compiled" }, { nonsense: true }];
    const body = JSON.stringify(records, null, 2);
    const res = await post(drain, body, sign(body, drain.secret), "application/json");
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ drainId: drain.id, format: "json-array", received: 12, accepted: 10, skipped: 2, findings: 0, proposals: [] });
    // The parser re-serializes JSON differently from what was signed; only the raw bytes verify.
    expect((await post(drain, body, sign(JSON.stringify(records), drain.secret), "application/json")).status).toBe(403);
    expect((await post(drain, "[{", sign("[{", drain.secret), "application/json")).status).toBe(400);
  });

  it("refuses an oversized body and rate limits a drain after its signature is verified", async () => {
    const drain = await createDrain();
    const huge = "x".repeat(1024 * 1024 + 1);
    expect((await post(drain, huge)).status).toBe(413);

    const line = ndjson([record(0, 0, { ip: "190.0.0.1" })]);
    // Unsigned requests do not use up the allowance of the real sender.
    for (let i = 0; i < 70; i++) await post(drain, line, "0".repeat(40));
    const statuses: number[] = [];
    for (let i = 0; i < 62; i++) statuses.push((await post(drain, line)).status);
    expect(statuses.slice(0, 60).every((s) => s === 202)).toBe(true);
    expect(statuses.slice(60)).toEqual([429, 429]);
    h.clock.now += 61_000;
    expect((await post(drain, line)).status).toBe(202);
  });
});

describe("log drain detection to policy proposals", () => {
  let drain: Drain;

  it("learns ordinary traffic without proposing anything", async () => {
    drain = await createDrain();
    const before = await policyCount();
    await warm(drain, 14);
    expect(await proposals()).toEqual([]);
    expect(await policyCount()).toBe(before);
    const listed = await h.call(user(), "GET", "/v1/integrations/vercel/log-drains");
    const view = listed.body.items.find((d: { id: string }) => d.id === drain.id);
    expect(view).toMatchObject({ lastReceivedAt: h.clock.now, counters: { batches: 14, entriesReceived: 14 * 300, entriesAccepted: 14 * 300, entriesSkipped: 0, findings: 0 }, baseline: { windowsLearned: 13, openWindowStart: t0 + 13 * WINDOW_MS } });
  });

  it("turns a spike from a new network into exactly one DRAFT proposal carrying its evidence", async () => {
    events.length = 0;
    const before = await policyCount();
    const spike = (w: number) => [...normalWindow(w), ...burst(w, 200, (i) => ({ ip: `203.0.113.${(i % 250) + 1}`, path: `/productos/${i % 7}` }))];
    const during = await post(drain, ndjson(spike(14)));
    expect(during.body).toMatchObject({ accepted: 500, findings: 0 });
    // The window is evaluated when the first entry of a later one arrives.
    const after = await post(drain, ndjson(spike(15)));
    expect(after.status).toBe(202);
    expect(after.body.findings).toBe(1);
    expect(after.body.proposals).toHaveLength(1);
    expect(after.body.proposals[0]).toMatchObject({ kind: "cidr", value: "203.0.113.0/24", deduplicated: false, occurrences: 1 });

    const list = await proposals();
    expect(list).toHaveLength(1);
    const [proposal] = list;
    expect(proposal).toMatchObject({ drainId: drain.id, applicationId: app(), kind: "cidr", value: "203.0.113.0/24", rules: ["new-origin"], suggestedAction: "challenge", requiresReview: true, occurrences: 1, external: [] });
    expect(proposal?.evidence).toMatchObject({ windowStart: t0 + 14 * WINDOW_MS, windowEnd: t0 + 15 * WINDOW_MS, sampleCount: 200, observed: { requests: 200, total: 500, share: 0.4 }, baseline: { requests: 0, share: 0, windows: 14 } });
    expect(proposal?.policy).toMatchObject({ status: "DRAFT", mode: "enforce", action: { type: "deny" }, scope: {}, conditions: { field: "request.ip", operator: "in-cidr", value: ["203.0.113.0/24"] } });
    expect(JSON.stringify(proposal)).not.toContain(h.a.IMMUNE_TENANT_ID);

    expect(await policyCount()).toBe(before + 1);
    const policy = (await h.call(user(), "GET", `/v1/policies/${proposal?.policyId}`)).body;
    expect(policy).toMatchObject({ status: "DRAFT", category: "application", action: { type: "deny" }, source: { kind: "behavioral-learning", generatedBy: "deterministic", ref: `log-drain:${drain.id}` }, requiresApproval: true });
    expect(policy.explanation).toContain("Detector suggestion: challenge");
    expect(policy.explanation).toContain("review before enforcing");
    expect(policy.evidence[0]).toMatchObject({ kind: "runtime", ref: `log-drain:${drain.id}` });
    expect(policy.evidence[0].summary).toContain("observed 200 of 500 requests (40.0%)");
    expect(policy.evidence[0].summary).toContain("Baseline over 14 windows");
    expect(policy.evidence[0].summary).toContain("Sample count 200");

    const finding = events.filter((e) => e.type === "log-drain.finding");
    expect(finding).toHaveLength(1);
    expect(finding[0]).toMatchObject({ tenantId: h.a.IMMUNE_TENANT_ID, applicationId: app(), data: { drainId: drain.id, policyId: proposal?.policyId, kind: "cidr", value: "203.0.113.0/24", deduplicated: false } });
    const batches = events.filter((e) => e.type === "log-drain.batch");
    expect(batches).toHaveLength(2);
    expect(batches[1]?.data).toMatchObject({ received: 500, accepted: 500, skipped: 0, findings: 1, sampleOmitted: 480 });
    const sample = batches[1]?.data.sample as { network: string }[];
    expect(sample).toHaveLength(20);
    expect(JSON.stringify(sample)).not.toMatch(/203\.0\.113\.(?!0\/24)/);
    expect(events.some((e) => e.type === "policy.updated" && e.data.policyId === proposal?.policyId && e.data.status === "DRAFT")).toBe(true);
  });

  it("does not propose the same origin again while its proposal is open, and does once it is closed", async () => {
    const before = await policyCount();
    // Window 15 carried the spike too; it closes now.
    const second = await post(drain, ndjson(normalWindow(16)));
    expect(second.body.proposals).toEqual([expect.objectContaining({ kind: "cidr", value: "203.0.113.0/24", deduplicated: true, occurrences: 2 })]);
    expect(await policyCount()).toBe(before);
    const [open] = await proposals();
    expect(open).toMatchObject({ occurrences: 2, lastWindowStart: t0 + 15 * WINDOW_MS, policy: { status: "DRAFT" } });
    expect(open?.evidence.windowStart).toBe(t0 + 15 * WINDOW_MS);

    expect((await h.call(user(), "POST", `/v1/policies/${open?.policyId}/revoke`, {})).status).toBe(200);
    await post(drain, ndjson([...normalWindow(17), ...burst(17, 200, (i) => ({ ip: `203.0.113.${(i % 250) + 1}` }))]));
    const third = await post(drain, ndjson(normalWindow(18)));
    expect(third.body.proposals).toEqual([expect.objectContaining({ kind: "cidr", value: "203.0.113.0/24", deduplicated: false, occurrences: 3 })]);
    expect(await policyCount()).toBe(before + 1);
    const list = await proposals();
    expect(list).toHaveLength(1);
    expect(list[0]?.policyId).not.toBe(open?.policyId);
    expect(list[0]?.policy.status).toBe("DRAFT");
    await h.call(user(), "POST", `/v1/policies/${list[0]?.policyId}/revoke`, {});
  });

  it("keeps drains, proposals and ingest of one tenant away from another", async () => {
    const other = h.b.IMMUNE_USER_TOKEN;
    expect((await h.call(other, "GET", "/v1/integrations/vercel/log-drains")).body.items).toEqual([]);
    expect(await proposals(other)).toEqual([]);
    // Naming another tenant's application filters to nothing, as on every other list route.
    expect((await h.call(other, "GET", `/v1/integrations/vercel/log-drains?applicationId=${app()}`)).body).toEqual({ items: [] });
    expect((await h.call(other, "GET", `/v1/integrations/vercel/log-drains/proposals?applicationId=${app()}`)).body).toEqual({ items: [] });
    expect((await h.call(other, "DELETE", `/v1/integrations/vercel/log-drains/${drain.id}`)).status).toBe(404);
    const [mine] = await proposals();
    expect((await h.call(other, "GET", `/v1/policies/${mine?.policyId}`)).status).toBe(404);

    const theirs = await createDrain(other, h.b.IMMUNE_APP_ID);
    const body = ndjson(normalWindow(0));
    // Another tenant's secret does not open this drain.
    expect((await post(drain, body, sign(body, theirs.secret))).status).toBe(403);
    expect((await post(theirs, body)).status).toBe(202);
    expect((await h.call(other, "GET", "/v1/integrations/vercel/log-drains")).body.items).toHaveLength(1);
    expect((await h.call(user(), "GET", "/v1/integrations/vercel/log-drains")).body.items.some((d: { id: string }) => d.id === theirs.id)).toBe(false);

    expect((await h.call(user(), "DELETE", `/v1/integrations/vercel/log-drains/${drain.id}`)).status).toBe(204);
    expect((await post(drain, body)).status).toBe(404);
  });
});

describe("log drain detector settings", () => {
  it("uses the drain's own window length and proposes only the origin kinds it was registered for", async () => {
    const windowMs = 30_000;
    const created = await h.call(user(), "POST", "/v1/integrations/vercel/log-drains", { applicationId: app(), detector: { windowSeconds: 30, proposeKinds: ["user-agent"] } });
    expect(created.status).toBe(201);
    expect(created.body.drain.detector).toEqual({ windowSeconds: 30, proposeKinds: ["user-agent"] });
    const drain: Drain = { id: created.body.drain.id, secret: created.body.secret, path: new URL(created.body.ingestUrl).pathname };
    const start = Math.floor(h.clock.now / windowMs) * windowMs - 40 * windowMs;
    const at = (window: number, records: ReturnType<typeof record>[]) =>
      records.map((r, i) => {
        const timestamp = start + window * windowMs + (i % 29) * 1000;
        return { ...r, timestamp, proxy: { ...r.proxy, timestamp } };
      });
    for (let w = 0; w < 14; w++) expect((await post(drain, ndjson(at(w, normalWindow(0))))).status).toBe(202);
    const listed = await h.call(user(), "GET", "/v1/integrations/vercel/log-drains");
    expect(listed.body.items.find((d: { id: string }) => d.id === drain.id).baseline).toMatchObject({ windowsLearned: 13, openWindowStart: start + 13 * windowMs });

    // A scanner from a network and a country the baseline never saw: all three dimensions would report it.
    const scanner = burst(0, 150, (i) => ({ ip: `198.51.100.${(i % 200) + 1}`, userAgent: "nikto/2.5.0", path: i % 2 === 0 ? "/.env" : "/.git/config", status: 404 }));
    await post(drain, ndjson(at(14, [...normalWindow(0), ...scanner])));
    const closing = await post(drain, ndjson(at(15, normalWindow(0))));
    // Three rules fired for the user agent (new origin, errors, sensitive paths); the network and country ones are not reported.
    expect(closing.body.findings).toBe(3);
    expect(closing.body.suppressed).toBeGreaterThanOrEqual(2);
    expect(closing.body.proposals).toEqual([expect.objectContaining({ kind: "user-agent", value: "nikto", deduplicated: false })]);
    const mine = (await proposals()).filter((p) => p.drainId === drain.id);
    expect(mine.map((p) => `${p.kind}:${p.value}`)).toEqual(["user-agent:nikto"]);
    expect(mine[0]?.evidence).toMatchObject({ windowStart: start + 14 * windowMs, windowEnd: start + 15 * windowMs });
    await h.call(user(), "POST", `/v1/policies/${mine[0]?.policyId}/revoke`, {});
    expect((await h.call(user(), "DELETE", `/v1/integrations/vercel/log-drains/${drain.id}`)).status).toBe(204);

    for (const detector of [{ windowSeconds: 5 }, { windowSeconds: 30.5 }, { proposeKinds: [] }, { proposeKinds: ["asn"] }, { thresholds: {} }]) {
      expect((await h.call(user(), "POST", "/v1/integrations/vercel/log-drains", { applicationId: app(), detector })).status).toBe(400);
    }
  });
});

describe("log drain proposal to the customer's firewall", () => {
  it("closes a quiet drain's window from the worker, and an approved proposal deploys its origin rule to Vercel", async () => {
    expect((await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: VERCEL_TOKEN, projectId: "prj_demo", applicationId: app() } })).status).toBe(200);
    expect((await h.call(user(), "PUT", "/v1/authority", { applicationId: app(), matrix: { "apply-external-waf-policies": { mode: "automatic" } } })).status).toBe(200);
    const drain = await createDrain();
    await warm(drain, 14);
    const scanner = burst(14, 150, (i) => ({ ip: `198.51.100.${(i % 200) + 1}`, userAgent: "sqlmap/1.8.4#stable (https://sqlmap.org)", path: i % 2 === 0 ? "/.env" : "/wp-login.php" }));
    expect((await post(drain, ndjson([...normalWindow(14), ...scanner]))).body.findings).toBe(0);

    // No later traffic arrives: the window stays open until the worker job sees the drain idle.
    expect(await closeIdleDrainWindows(h.cp.ctx)).toEqual({ closed: 0, findings: 0, proposals: 0 });
    h.clock.now += 121_000;
    const closed = await closeIdleDrainWindows(h.cp.ctx);
    // Drains left open by the earlier tests are closed in the same pass; only this one had anything to report.
    expect(closed.closed).toBeGreaterThanOrEqual(1);
    expect(closed.proposals).toBe(3);
    expect(await closeIdleDrainWindows(h.cp.ctx)).toEqual({ closed: 0, findings: 0, proposals: 0 });

    const list = (await proposals()).filter((p) => p.drainId === drain.id);
    expect(list.map((p) => `${p.kind}:${p.value}`).sort()).toEqual(["cidr:198.51.100.0/24", "country:CN", "user-agent:sqlmap"]);
    const network = list.find((p) => p.kind === "cidr");
    const country = list.find((p) => p.kind === "country");
    if (!network || !country) throw new Error("expected a network and a country proposal");
    const agent = list.find((p) => p.kind === "user-agent");
    expect(network).toMatchObject({ suggestedAction: "deny", requiresReview: false, rules: expect.arrayContaining(["new-origin", "sensitive-path-concentration"]), policy: { status: "DRAFT", action: { type: "deny" }, scope: { routes: ["/.env*", "/wp-login.php*"] }, conditions: { field: "request.ip", operator: "in-cidr", value: ["198.51.100.0/24"] } } });
    expect(country).toMatchObject({ suggestedAction: "challenge", requiresReview: true, policy: { status: "DRAFT", action: { type: "deny" }, conditions: { field: "request.country", operator: "in", value: ["CN"] } } });
    expect(agent).toMatchObject({ suggestedAction: "deny", policy: { status: "DRAFT", conditions: { field: "request.userAgent", operator: "contains", value: "sqlmap" } } });

    // Nothing reaches the firewall while the proposals are drafts.
    const immuneRules = () => vercel.rules.filter((r) => String(r.name).startsWith("immune-"));
    expect(immuneRules()).toHaveLength(0);

    const enforce = async (policyId: string) => {
      expect((await h.call(user(), "POST", `/v1/policies/${policyId}/enforce`)).status).toBe(409);
      const validated = await h.call(user(), "POST", `/v1/policies/${policyId}/validate`);
      expect(validated.body.policy.status).toBe("VALIDATED");
      expect(validated.body.static).toMatchObject({ ok: true, edgeRepresentable: true });
      const submitted = await h.call(user(), "POST", `/v1/policies/${policyId}/submit`, {});
      expect(submitted.body.policy.status).toBe("PENDING_APPROVAL");
      const approval = submitted.body.approval;
      expect((await h.call(user(), "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: approval.actionHash })).status).toBe(200);
      const enforced = await h.call(user(), "POST", `/v1/policies/${policyId}/enforce`);
      expect(enforced.status).toBe(200);
      return enforced.body;
    };

    const enforcedNetwork = await enforce(network.policyId);
    expect(enforcedNetwork.policy.status).toBe("ENFORCING");
    expect(enforcedNetwork.external).toEqual([expect.objectContaining({ provider: "vercel", status: "active", resourceId: expect.any(String) })]);
    expect(immuneRules()).toHaveLength(1);
    const networkRule = immuneRules()[0] as { id: string; action: unknown; conditionGroup: { conditions: { type: string; op: string; value: unknown }[] }[] };
    expect(networkRule.id).toBe(enforcedNetwork.external[0].resourceId);
    expect(networkRule.conditionGroup).toHaveLength(2);
    for (const group of networkRule.conditionGroup) {
      expect(group.conditions).toContainEqual({ type: "ip_address", op: "inc", value: ["198.51.100.0/24"] });
      expect(group.conditions.some((c) => c.type === "path" && c.op === "re")).toBe(true);
    }
    expect(JSON.stringify(networkRule.action)).toContain("deny");

    const enforcedCountry = await enforce(country.policyId);
    expect(enforcedCountry.external[0]).toMatchObject({ provider: "vercel", status: "active" });
    const countryRule = vercel.rules.find((r) => r.id === enforcedCountry.external[0].resourceId) as { conditionGroup: { conditions: unknown[] }[] };
    expect(countryRule.conditionGroup).toEqual([{ conditions: [{ type: "geo_country", op: "inc", value: ["CN"] }] }]);

    const after = (await proposals()).filter((p) => p.drainId === drain.id);
    expect(after.find((p) => p.kind === "cidr")).toMatchObject({ policy: { status: "ENFORCING" }, external: [{ provider: "vercel", status: "active", resourceId: networkRule.id }] });

    // An enforcing policy still counts as covering the origin: the same scanner later only adds to its counter.
    const policiesBefore = await policyCount();
    await post(drain, ndjson([...normalWindow(16), ...burst(16, 150, (i) => ({ ip: `198.51.100.${(i % 200) + 1}`, userAgent: "sqlmap/1.8.4#stable (https://sqlmap.org)", path: "/.env", status: 404 }))]));
    const again = await post(drain, ndjson(normalWindow(17)));
    expect(again.body.proposals.every((p: { deduplicated: boolean }) => p.deduplicated)).toBe(true);
    expect(again.body.proposals).toHaveLength(3);
    expect(await policyCount()).toBe(policiesBefore);
  });
});
