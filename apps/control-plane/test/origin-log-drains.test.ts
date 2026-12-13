import { createHmac } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHarness, type Harness } from "./harness";

const WINDOW_MS = 5 * 60 * 1000;
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";

let h: Harness;
let t0: number;
let seq = 0;

beforeAll(async () => {
  h = await createHarness({ config: { logDrain: { maxBodyBytes: 1024 * 1024, maxBatchesPerMinute: 60, idleCloseMs: 120_000, geoRanges: null, geoRangesFile: null } } });
  // Every log window is already over by the harness clock, as it would be for an application shipping real traffic.
  t0 = Math.floor(h.clock.now / WINDOW_MS) * WINDOW_MS - 100 * WINDOW_MS;
});
afterAll(async () => {
  await h.close();
});

const user = () => h.a.IMMUNE_USER_TOKEN;
const app = () => h.a.IMMUNE_APP_ID;

interface Hit {
  ip: string;
  country: string;
  path?: string;
  status?: number;
  userAgent?: string;
}

/** One record in the origin access log wire format (packages/log-sources/src/origin.ts). */
function record(window: number, offset: number, hit: Hit) {
  return { ts: t0 + window * WINDOW_MS + (offset % 290) * 1000, ip: hit.ip, method: "GET", path: hit.path ?? "/", status: hit.status ?? 200, userAgent: hit.userAgent ?? CHROME, country: hit.country, requestId: `ray_${++seq}`, ms: 3 };
}

/** 300 requests: 291 from 30 Argentine /24 networks, 9 from Uruguay. The same mix the Vercel drain tests learn from. */
function normalWindow(window: number) {
  const records = [];
  for (let i = 0; i < 291; i++) records.push(record(window, i, { ip: `190.0.${i % 30}.${(i % 200) + 1}`, country: "AR", userAgent: i % 3 === 0 ? FIREFOX : CHROME, path: i % 10 === 0 ? "/login" : `/productos/${i % 7}`, status: i % 50 === 0 ? 404 : 200 }));
  for (let i = 0; i < 9; i++) records.push(record(window, 291 + i, { ip: `200.40.1.${i + 1}`, country: "UY" }));
  return records;
}

const ndjson = (records: unknown[]) => records.map((r) => JSON.stringify(r)).join("\n");
const sign = (body: string, secret: string) => createHmac("sha1", secret).update(body).digest("hex");

interface Drain {
  id: string;
  secret: string;
  path: string;
}

async function createDrain(provider: "origin" | "vercel" = "origin", token = user(), applicationId = app()): Promise<Drain> {
  const res = await h.call(token, "POST", `/v1/integrations/${provider}/log-drains`, { applicationId });
  if (res.status !== 201) throw new Error(`create drain: ${res.status} ${JSON.stringify(res.body)}`);
  return { id: res.body.drain.id, secret: res.body.secret, path: new URL(res.body.ingestUrl).pathname };
}

const post = (drain: Drain, body: string, signature = sign(body, drain.secret), contentType = "application/x-ndjson") =>
  h.call(null, "POST", drain.path, body, { "content-type": contentType, "x-vercel-signature": signature });

describe("origin access log drain", () => {
  it("registers with the ingest URL and secret shown once, and lists apart from the Vercel drains", async () => {
    const created = await h.call(user(), "POST", "/v1/integrations/origin/log-drains", { applicationId: app() });
    expect(created.status).toBe(201);
    expect(created.body.secret.length).toBeGreaterThanOrEqual(32);
    expect(created.body.signatureHeader).toBe("x-vercel-signature");
    expect(created.body.ingestUrl).toBe(`http://localhost:4100/v1/integrations/origin/log-drain/${created.body.drain.id}`);
    expect(created.body.drain).toMatchObject({ applicationId: app(), provider: "origin", label: "Origin access log", ingestUrl: created.body.ingestUrl, lastReceivedAt: null, counters: { batches: 0, entriesReceived: 0 }, detector: { windowSeconds: 300, proposeKinds: ["country", "cidr", "user-agent"] } });

    const vercel = await createDrain("vercel");
    const ids = async (provider: string) => (await h.call(user(), "GET", `/v1/integrations/${provider}/log-drains?applicationId=${app()}`)).body.items.map((d: { id: string }) => d.id);
    expect(await ids("origin")).toContain(created.body.drain.id);
    expect(await ids("origin")).not.toContain(vercel.id);
    expect(await ids("vercel")).not.toContain(created.body.drain.id);

    const listed = await h.call(user(), "GET", "/v1/integrations/origin/log-drains");
    const trail = await h.call(user(), "GET", "/v1/audit?action=log-drain.create&limit=50");
    expect(JSON.stringify([listed.body, trail.body])).not.toContain(created.body.secret);

    const given = await h.call(user(), "POST", "/v1/integrations/origin/log-drains", { applicationId: app(), label: "ledgerly", secret: "s".repeat(40), detector: { windowSeconds: 30 } });
    expect(given.body).toMatchObject({ secret: "s".repeat(40), drain: { label: "ledgerly", detector: { windowSeconds: 30 } } });

    expect((await h.call(user(), "POST", "/v1/integrations/origin/log-drains", { applicationId: h.b.IMMUNE_APP_ID })).status).toBe(404);
    expect((await h.call(h.a.IMMUNE_MCP_TOKEN, "POST", "/v1/integrations/origin/log-drains", { applicationId: app() })).status).toBe(403);
    expect((await h.call(null, "POST", "/v1/integrations/origin/log-drains", { applicationId: app() })).status).toBe(401);
    expect((await h.call(user(), "POST", "/v1/integrations/origin/log-drains", { applicationId: app(), detector: { windowSeconds: 5 } })).status).toBe(400);

    const openapi = await h.call(null, "GET", "/v1/openapi.json");
    expect(Object.keys(openapi.body.paths)).toEqual(expect.arrayContaining(["/v1/integrations/origin/log-drains", "/v1/integrations/origin/log-drain/{drainId}"]));
  });

  it("accepts a signed batch as NDJSON or a JSON array and reports what it skipped", async () => {
    const drain = await createDrain();
    const first = normalWindow(0).slice(0, 20);
    const records = [...first, { ...record(0, 1, { ip: "190.0.1.1", country: "AR" }), requestId: first[0]?.requestId }, { ts: t0, ip: "not-an-ip", method: "GET", path: "/", status: 200 }];
    const accepted = await post(drain, ndjson(records));
    expect(accepted.status).toBe(202);
    expect(accepted.body).toMatchObject({ drainId: drain.id, format: "ndjson", received: 22, accepted: 20, skipped: 2, findings: 0, proposals: [] });

    const iso = normalWindow(0).slice(0, 5).map((r) => ({ ...r, ts: new Date(r.ts).toISOString() }));
    const array = await post(drain, JSON.stringify(iso), undefined, "application/json");
    expect(array.status).toBe(202);
    expect(array.body).toMatchObject({ format: "json-array", received: 5, accepted: 5, skipped: 0 });

    const listed = await h.call(user(), "GET", "/v1/integrations/origin/log-drains");
    expect(listed.body.items.find((d: { id: string }) => d.id === drain.id)).toMatchObject({ counters: { batches: 2, entriesReceived: 27, entriesAccepted: 25, entriesSkipped: 2 }, lastReceivedAt: h.clock.now });

    const funnel = await h.call(user(), "GET", `/v1/integrations/origin/log-drains/${drain.id}/funnel`);
    expect(funnel.status).toBe(200);
    expect(funnel.body).toMatchObject({ drainId: drain.id, provider: "origin", readable: true });

    expect((await post(drain, "[{")).status).toBe(400);
  });

  it("answers one 403 for every signature failure and stores nothing", async () => {
    const drain = await createDrain();
    const body = ndjson(normalWindow(0).slice(0, 10));
    const missing = await h.call(null, "POST", drain.path, body, { "content-type": "application/x-ndjson" });
    const wrong = await post(drain, body, sign(body, "another-secret"));
    const malformed = await post(drain, body, "not-hex");
    const tampered = await post(drain, `${body}\n`, sign(body, drain.secret));
    const bearer = await h.call(user(), "POST", drain.path, body, { "content-type": "application/x-ndjson" });
    for (const res of [missing, wrong, malformed, tampered, bearer]) {
      expect(res.status).toBe(403);
      expect(res.body.error).toMatchObject({ code: "forbidden", message: "invalid drain signature" });
    }
    const listed = await h.call(user(), "GET", "/v1/integrations/origin/log-drains");
    expect(listed.body.items.find((d: { id: string }) => d.id === drain.id).counters.batches).toBe(0);
  });

  it("answers 404 when a drain is addressed on the other provider's URL, even with a valid signature", async () => {
    const origin = await createDrain("origin");
    const vercel = await createDrain("vercel");
    const body = ndjson(normalWindow(0).slice(0, 10));

    const vercelOnOrigin = await post({ ...vercel, path: `/v1/integrations/origin/log-drain/${vercel.id}` }, body);
    const originOnVercel = await post({ ...origin, path: `/v1/integrations/vercel/log-drain/${origin.id}` }, body);
    const unknown = await post({ ...origin, path: "/v1/integrations/origin/log-drain/drn_missing" }, body);
    for (const res of [vercelOnOrigin, originOnVercel, unknown]) {
      expect(res.status).toBe(404);
      expect(res.body.error).toMatchObject({ code: "not_found" });
    }

    for (const [provider, drain] of [["vercel", origin], ["origin", vercel]] as const) {
      expect((await h.call(user(), "GET", `/v1/integrations/${provider}/log-drains/${drain.id}/funnel`)).status).toBe(404);
      expect((await h.call(user(), "DELETE", `/v1/integrations/${provider}/log-drains/${drain.id}`)).status).toBe(404);
    }
    expect((await post(origin, body)).status).toBe(202);
  });

  it("keeps another tenant from seeing, reading or deleting the drain, and stops accepting it once deleted", async () => {
    const drain = await createDrain();
    const body = ndjson(normalWindow(0).slice(0, 10));
    const other = h.b.IMMUNE_USER_TOKEN;

    expect((await h.call(other, "GET", "/v1/integrations/origin/log-drains")).body.items).toEqual([]);
    expect((await h.call(other, "GET", `/v1/integrations/origin/log-drains/${drain.id}/funnel`)).status).toBe(404);
    expect((await h.call(other, "DELETE", `/v1/integrations/origin/log-drains/${drain.id}`)).status).toBe(404);
    expect((await post(drain, body)).status).toBe(202);

    const theirs = await createDrain("origin", other, h.b.IMMUNE_APP_ID);
    expect((await h.call(user(), "GET", "/v1/integrations/origin/log-drains")).body.items.some((d: { id: string }) => d.id === theirs.id)).toBe(false);
    expect((await h.call(user(), "DELETE", `/v1/integrations/origin/log-drains/${theirs.id}`)).status).toBe(404);

    expect((await h.call(user(), "DELETE", `/v1/integrations/origin/log-drains/${drain.id}`)).status).toBe(204);
    expect((await post(drain, body)).status).toBe(404);
    const trail = await h.call(user(), "GET", "/v1/audit?action=log-drain.delete&limit=50");
    expect(trail.body.items.some((e: { resourceId: string }) => e.resourceId === drain.id)).toBe(true);
  });

  it("learns a baseline and proposes the user agent, network and country of a burst, from the country the application reported", async () => {
    const drain = await createDrain();
    for (let w = 0; w < 14; w++) expect((await post(drain, ndjson(normalWindow(w)))).status).toBe(202);
    const listed = await h.call(user(), "GET", "/v1/integrations/origin/log-drains");
    expect(listed.body.items.find((d: { id: string }) => d.id === drain.id).baseline).toMatchObject({ windowsLearned: 13, openWindowStart: t0 + 13 * WINDOW_MS });

    const scanner = Array.from({ length: 150 }, (_, i) => record(14, i, { ip: `198.51.100.${(i % 200) + 1}`, country: "CN", userAgent: "nikto/2.5.0", path: i % 2 === 0 ? "/.env" : "/.git/config", status: 404 }));
    expect((await post(drain, ndjson([...normalWindow(14), ...scanner]))).body.findings).toBe(0);
    const closing = await post(drain, ndjson(normalWindow(15)));
    expect(closing.status).toBe(202);
    expect(closing.body.proposals).toEqual(expect.arrayContaining([expect.objectContaining({ kind: "user-agent", value: "nikto", deduplicated: false })]));

    const proposals = (await h.call(user(), "GET", "/v1/integrations/vercel/log-drains/proposals")).body.items.filter((p: { drainId: string }) => p.drainId === drain.id);
    expect(proposals.map((p: { kind: string; value: string }) => `${p.kind}:${p.value}`).sort()).toEqual(["cidr:198.51.100.0/24", "country:CN", "user-agent:nikto"]);
    const agent = proposals.find((p: { kind: string }) => p.kind === "user-agent");
    expect(agent).toMatchObject({ suggestedAction: "deny", evidence: { windowStart: t0 + 14 * WINDOW_MS }, policy: { status: "DRAFT", action: { type: "deny" }, conditions: { field: "request.userAgent", operator: "contains", value: "nikto" } } });
    expect((await h.call(h.b.IMMUNE_USER_TOKEN, "GET", "/v1/integrations/vercel/log-drains/proposals")).body.items).toEqual([]);
  });
});
