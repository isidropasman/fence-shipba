import { createHmac } from "node:crypto";
import { DeterministicLocalProvider } from "@fence/ai";
import { alarmFirings, incidents, policies } from "@fence/db/schema";
import type { Policy } from "@fence/policy-schema";
import { and, eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runAlarmAgents } from "../src/services/alarms";
import { setGrant } from "../src/services/authority";
import { createHarness, type Harness } from "./harness";

const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const SCRIPT = "python-requests/2.31.0";
const SQLI = "id=1%27%20union%20select%20password%20from%20users--&session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc";

let h: Harness;
let seq = 0;
let t0: number;

beforeAll(async () => {
  // The selection path of the agent is exercised with the local test adapter told to pick the first candidate.
  h = await createHarness({ llm: new DeterministicLocalProvider({ candidate: 0 }) });
  t0 = h.clock.now - 60_000;
});
afterAll(async () => {
  await h.close();
});

interface Hit {
  at: number;
  ip: string;
  path: string;
  status: number;
  method?: string;
  userAgent?: string;
  wafAction?: string;
  wafRuleId?: string;
}

function record(hit: Hit) {
  const id = `req_${++seq}`;
  const timestamp = t0 + hit.at;
  return {
    id,
    source: "lambda",
    timestamp,
    requestId: id,
    proxy: { timestamp, method: hit.method ?? "GET", host: "shop.example", path: hit.path, userAgent: [hit.userAgent ?? CHROME], statusCode: hit.status, clientIp: hit.ip, region: "gru1", ...(hit.wafAction ? { wafAction: hit.wafAction, wafRuleId: hit.wafRuleId } : {}) },
  };
}

const ndjson = (records: unknown[]) => records.map((r) => JSON.stringify(r)).join("\n");

async function drain(): Promise<{ path: string; secret: string; id: string }> {
  const res = await h.call(h.a.FENCE_USER_TOKEN, "POST", "/v1/integrations/vercel/log-drains", { applicationId: h.a.FENCE_APP_ID });
  if (res.status !== 201) throw new Error(`create drain: ${res.status}`);
  return { id: res.body.drain.id, secret: res.body.secret, path: new URL(res.body.ingestUrl).pathname };
}

const post = (d: { path: string; secret: string }, body: string) =>
  h.call(null, "POST", d.path, body, { "content-type": "application/x-ndjson", "x-vercel-signature": createHmac("sha1", d.secret).update(body).digest("hex") });

const firings = () => h.db.db.select().from(alarmFirings).where(eq(alarmFirings.tenantId, h.a.FENCE_TENANT_ID));

/** A scraper cut by the firewall's rate limit (A1), and an SQL injection answered 200 (A2), in one drain batch. */
function attackBatch() {
  return [
    record({ at: 0, ip: "203.0.113.7", path: "/api/search?q=shoes", status: 200, userAgent: SCRIPT }),
    record({ at: 4_000, ip: "203.0.113.7", path: "/api/search?q=boots", status: 200, userAgent: SCRIPT }),
    ...[10_000, 11_000, 12_000, 13_000].map((at, i) => record({ at, ip: i % 2 ? "203.0.113.9" : "203.0.113.7", path: `/api/search?q=item${i}`, status: 429, userAgent: SCRIPT, wafAction: "rate_limit", wafRuleId: "rule_search_rl" })),
    // A bare 429 from elsewhere: no firewall field, so nothing is inferred from it.
    ...[10_000, 11_000, 12_000, 13_000].map((at) => record({ at, ip: "192.0.2.50", path: "/api/search", status: 429, userAgent: SCRIPT })),
    record({ at: 20_000, ip: "198.51.100.23", path: `/api/items?${SQLI}`, status: 200, userAgent: "sqlmap/1.8" }),
    record({ at: 21_000, ip: "190.0.1.2", path: "/api/items?id=7", status: 200 }),
  ];
}

describe("alarms over a Vercel drain", () => {
  let d: { path: string; secret: string; id: string };

  it("fires A1 and A2 from one batch, persists the redacted window and opens an incident for A2", async () => {
    d = await drain();
    const res = await post(d, ndjson(attackBatch()));
    expect(res.status).toBe(202);
    expect(res.body.alarms.buffered).toBe(true);
    const fired = res.body.alarms.fired.map((f: { alarm: string; key: string }) => `${f.alarm} ${f.key}`).sort();
    expect(fired).toEqual(["A1 203.0.113.0/24", "A2 198.51.100.0/24 /api/items"]);

    const rows = await firings();
    expect(rows).toHaveLength(2);
    const a1 = rows.find((r) => r.alarm === "A1");
    const a2 = rows.find((r) => r.alarm === "A2");
    if (!a1 || !a2) throw new Error("missing firing");
    expect(a1).toMatchObject({ applicationId: h.a.FENCE_APP_ID, drainId: d.id, key: "203.0.113.0/24", keyKind: "network", severity: "medium", agentStatus: "pending", triggerAt: t0 + 12_000 });
    expect(a1.metrics).toMatchObject({ rateLimited: 3, wafRuleId: "rule_search_rl" });
    // Window: the actor's entries since its first one (12s before the trigger), up to the triggering entry.
    expect(a1.windowFrom).toBe(t0);
    expect(a1.windowTo).toBe(t0 + 12_000);
    const window = a1.window as { at: number; network: string; query?: string; status: number; wafAction?: string }[];
    expect(window.map((e) => e.at)).toEqual([t0, t0 + 4_000, t0 + 10_000, t0 + 11_000, t0 + 12_000]);
    expect(window.every((e) => e.network === "203.0.113.0/24")).toBe(true);
    expect(window.map((e) => e.query)).toEqual(["q=[redacted:5]", "q=[redacted:5]", "q=[redacted:5]", "q=[redacted:5]", "q=[redacted:5]"]);
    expect(window.filter((e) => e.wafAction === "rate_limit")).toHaveLength(3);
    expect(JSON.stringify(a1.window)).not.toContain("203.0.113.7");

    const a2Window = JSON.stringify(a2.window);
    expect(a2Window).toContain("id=1' union select password from users--");
    expect(a2Window).toContain("session=[redacted:");
    expect(a2Window).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(a2.severity).toBe("critical");
    expect(a2.incidentId).not.toBeNull();
    const [incident] = await h.db.db.select().from(incidents).where(and(eq(incidents.tenantId, h.a.FENCE_TENANT_ID), eq(incidents.id, a2.incidentId ?? "")));
    expect(incident).toBeDefined();

    // Nothing was proposed on the request path.
    expect((await h.db.db.select().from(policies).where(eq(policies.tenantId, h.a.FENCE_TENANT_ID))).length).toBe(0);
  });

  it("the off-path agent turns each firing into a DRAFT proposal, never active", async () => {
    const result = await runAlarmAgents(h.cp.ctx);
    expect(result.proposed).toBe(2);
    const rows = await firings();
    for (const row of rows) {
      expect(row.agentStatus).toBe("proposed");
      expect(row.agentCalledModel).toBe(true);
      expect(row.policyId).not.toBeNull();
      const [policy] = await h.db.db.select().from(policies).where(and(eq(policies.tenantId, h.a.FENCE_TENANT_ID), eq(policies.id, row.policyId ?? "")));
      const data = policy?.data as Policy;
      expect(policy?.status).toBe("DRAFT");
      expect(data.mode).toBe("shadow");
      expect(data.source).toMatchObject({ generatedBy: "llm-proposal", ref: `alarm:${row.id}` });
      if (row.alarm === "A1") expect(data.conditions).toEqual({ field: "request.userAgent", operator: "contains", value: "python-requests" });
      if (row.alarm === "A2") {
        expect(data.scope.routes).toEqual(["/api/items"]);
        expect(data.conditions).toEqual({ field: "request.query.id", operator: "contains", value: "union select" });
        expect(data.incidentId).toBe(row.incidentId);
      }
    }
  });

  it("suppresses a second firing of the same alarm and key inside the cooldown", async () => {
    const again = [14_000, 15_000, 16_000, 17_000].map((at) => record({ at, ip: "203.0.113.7", path: "/api/search?q=more", status: 429, userAgent: SCRIPT, wafAction: "rate_limit", wafRuleId: "rule_search_rl" }));
    const res = await post(d, ndjson(again));
    expect(res.status).toBe(202);
    expect(res.body.alarms.fired).toEqual([]);
    expect(res.body.alarms.suppressed).toBe(1);
    const rows = await firings();
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => r.alarm === "A1")?.suppressed).toBe(1);
  });

  it("lists firings tenant-scoped with cursor pagination, the window only on the item", async () => {
    const first = await h.call(h.a.FENCE_USER_TOKEN, "GET", "/v1/alarms?limit=1");
    expect(first.status).toBe(200);
    expect(first.body.items).toHaveLength(1);
    expect(first.body.items[0].window.entries).toBeUndefined();
    expect(first.body.nextCursor).toEqual(expect.any(String));
    const second = await h.call(h.a.FENCE_USER_TOKEN, "GET", `/v1/alarms?limit=1&cursor=${first.body.nextCursor}`);
    expect(second.body.items).toHaveLength(1);
    expect(second.body.nextCursor).toBeNull();
    expect(new Set([first.body.items[0].id, second.body.items[0].id]).size).toBe(2);

    const a2 = (await h.call(h.a.FENCE_USER_TOKEN, "GET", "/v1/alarms?alarm=A2")).body.items[0];
    expect(a2).toMatchObject({ alarm: "A2", name: "signature-reached-app", agent: { status: "proposed" } });
    const detail = await h.call(h.a.FENCE_USER_TOKEN, "GET", `/v1/alarms/${a2.id}`);
    expect(detail.body.window.entries.length).toBeGreaterThan(0);

    expect((await h.call(h.b.FENCE_USER_TOKEN, "GET", "/v1/alarms")).body.items).toEqual([]);
    expect((await h.call(h.b.FENCE_USER_TOKEN, "GET", `/v1/alarms/${a2.id}`)).status).toBe(404);
    expect((await h.call(h.b.FENCE_USER_TOKEN, "GET", `/v1/alarms?applicationId=${h.a.FENCE_APP_ID}`)).status).toBe(404);
  });

  it("records and surfaces an alarm without a proposal when AI is unavailable or the tenant budget is spent", async () => {
    const llm = h.cp.ctx.llm;
    const scan = (net: string, base: number) => Array.from({ length: 22 }, (_, i) => record({ at: base + i * 500, ip: `${net}.9`, path: `/probe-${net}-${i}/.env`, status: 404, userAgent: "Mozilla/5.0 zgrab/0.x" }));
    h.cp.ctx.llm = undefined;
    try {
      expect((await post(d, ndjson(scan("100.64.1", 30_000)))).body.alarms.fired.map((f: { alarm: string }) => f.alarm)).toEqual(["A4"]);
      expect((await runAlarmAgents(h.cp.ctx))["ai-unavailable"]).toBe(1);
    } finally {
      h.cp.ctx.llm = llm;
    }
    const calls = h.cp.ctx.config.alarms.llmCallsPerTenantPerHour;
    h.cp.ctx.config.alarms.llmCallsPerTenantPerHour = 2;
    try {
      expect((await post(d, ndjson(scan("100.64.2", 45_000)))).body.alarms.fired.map((f: { alarm: string }) => f.alarm)).toEqual(["A4"]);
      expect((await runAlarmAgents(h.cp.ctx))["budget-exceeded"]).toBe(1);
    } finally {
      h.cp.ctx.config.alarms.llmCallsPerTenantPerHour = calls;
    }
    const a4 = (await firings()).filter((r) => r.alarm === "A4");
    expect(a4.map((r) => r.agentStatus).sort()).toEqual(["ai-unavailable", "budget-exceeded"]);
    expect(a4.every((r) => r.policyId === null && r.agentCalledModel === false)).toBe(true);
    expect((await h.db.db.select().from(policies).where(eq(policies.tenantId, h.a.FENCE_TENANT_ID))).length).toBe(2);
  });

  it("auto-shadow (opt-in) only moves a proposal to SHADOW when authorize allows it, never to ENFORCING", async () => {
    const scan = (net: string, base: number) => Array.from({ length: 22 }, (_, i) => record({ at: base + i * 500, ip: `${net}.9`, path: `/probe-${net}-${i}/.env`, status: 404, userAgent: "Mozilla/5.0 zgrab/0.x" }));
    h.cp.ctx.config.alarms.autoShadow = true;
    try {
      // Default authority for deny is ask-first: the proposal waits for a person.
      await post(d, ndjson(scan("100.64.3", 50_000)));
      expect((await runAlarmAgents(h.cp.ctx)).proposed).toBe(1);
      const asked = (await firings()).find((r) => r.key === "100.64.3.0/24");
      expect(asked?.agent).toMatchObject({ autoShadow: { stage: "authorize", status: "PENDING_APPROVAL" } });
      // With an automatic grant the same path ends in SHADOW.
      await setGrant(h.db.db, h.a.FENCE_TENANT_ID, h.a.FENCE_APP_ID, "block-endpoints", { mode: "automatic" }, "test", h.clock.now);
      await post(d, ndjson(scan("100.64.4", 55_000)));
      expect((await runAlarmAgents(h.cp.ctx)).proposed).toBe(1);
      const granted = (await firings()).find((r) => r.key === "100.64.4.0/24");
      expect(granted?.agent).toMatchObject({ autoShadow: { stage: "shadow", status: "SHADOW" } });
      const [policy] = await h.db.db.select().from(policies).where(and(eq(policies.tenantId, h.a.FENCE_TENANT_ID), eq(policies.id, granted?.policyId ?? "")));
      expect(policy?.status).toBe("SHADOW");
      expect((policy?.data as Policy).mode).toBe("shadow");
    } finally {
      h.cp.ctx.config.alarms.autoShadow = false;
    }
  });

  it("reports which alarms this drain cannot evaluate", async () => {
    const funnel = await h.call(h.a.FENCE_USER_TOKEN, "GET", `/v1/integrations/vercel/log-drains/${d.id}/funnel`);
    expect(funnel.status).toBe(200);
    // A Vercel drain carries the firewall action and the query string; A1 is active here.
    expect(funnel.body.alarms.inactive.map((i: { alarm: string }) => i.alarm)).not.toContain("A1");
  });
});
