import { behavioralEvents, auditEvents } from "@immune/db/schema";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { escalateStaleIncidents, runRetention, timeOutVerifications } from "../src/services/maintenance";
import { createHarness, type Harness } from "./harness";

let h: Harness;
let base: string;
beforeAll(async () => {
  h = await createHarness();
  base = await h.cp.app.listen({ port: 0, host: "127.0.0.1" });
});
afterAll(async () => {
  await h.close();
});

async function openStream(token: string, query = ""): Promise<{ events: { type: string; tenantId: string }[]; status: number; close(): void }> {
  const controller = new AbortController();
  const res = await fetch(`${base}/v1/events/stream${query}`, { headers: { authorization: `Bearer ${token}` }, signal: controller.signal });
  const events: { type: string; tenantId: string }[] = [];
  if (res.status === 200 && res.body) {
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    (async () => {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split("\n\n");
        buffer = frames.pop() ?? "";
        for (const frame of frames) {
          const data = frame.split("\n").find((l) => l.startsWith("data: "));
          if (data) events.push(JSON.parse(data.slice(6)));
        }
      }
    })().catch(() => undefined);
  }
  return { events, status: res.status, close: () => controller.abort() };
}

const until = async (predicate: () => boolean, ms = 5000) => {
  const deadline = Date.now() + ms;
  while (!predicate() && Date.now() < deadline) await new Promise((r) => setTimeout(r, 25));
};

describe("event stream", () => {
  it("delivers security events to the owning tenant only", async () => {
    const mine = await openStream(h.a.IMMUNE_USER_TOKEN);
    const theirs = await openStream(h.b.IMMUNE_USER_TOKEN);
    expect([mine.status, theirs.status]).toEqual([200, 200]);
    // Give the Redis subscription (when Redis is up) time to become the delivery path.
    await new Promise((r) => setTimeout(r, 300));
    const incident = await h.call(h.a.IMMUNE_USER_TOKEN, "POST", "/v1/incidents", { applicationId: h.a.IMMUNE_APP_ID, title: "Stream me", severity: "low" });
    const policy = await h.call(h.a.IMMUNE_USER_TOKEN, "POST", "/v1/policies", { applicationId: h.a.IMMUNE_APP_ID, proposal: { category: "application", title: "Stream", explanation: "x", scope: { routes: ["/s"] }, action: { type: "observe" }, evidence: [], confidence: 1 } });
    expect([incident.status, policy.status]).toEqual([201, 201]);
    await until(() => mine.events.length >= 2);
    expect(mine.events.map((e) => e.type).sort()).toEqual(["incident.created", "policy.updated"]);
    expect(mine.events.every((e) => e.tenantId === h.a.IMMUNE_TENANT_ID)).toBe(true);
    await new Promise((r) => setTimeout(r, 200));
    expect(theirs.events).toEqual([]);
    mine.close();
    theirs.close();

    expect((await openStream("immune_ut_bogus")).status).toBe(401);
    expect((await openStream(h.a.IMMUNE_API_KEY)).status).toBe(401);
    expect((await openStream(h.b.IMMUNE_USER_TOKEN, `?applicationId=${h.a.IMMUNE_APP_ID}`)).status).toBe(200);
    const viaQuery = await fetch(`${base}/v1/events/stream?access_token=${h.a.IMMUNE_USER_TOKEN}`, { signal: AbortSignal.timeout(2000) }).then((r) => r.status);
    expect(viaQuery).toBe(401);
  });
});

describe("maintenance jobs", () => {
  it("retention removes only rows past their retention and is safe to re-run", async () => {
    const now = h.clock.now;
    const row = (expiresAt: number, requestId: string) => ({ tenantId: h.a.IMMUNE_TENANT_ID, applicationId: h.a.IMMUNE_APP_ID, ts: now, origin: "runtime" as const, event: { requestId }, expiresAt });
    await h.db.db.insert(behavioralEvents).values([row(now - 1, "expired-1"), row(now - 1000, "expired-2"), row(now + 60_000, "fresh")]);
    const auditBefore = (await h.db.db.select().from(auditEvents)).length;
    const first = await runRetention(h.cp.ctx);
    expect(first.behavioral_events).toBe(2);
    expect(first.audit_events).toBe(0);
    const left = await h.db.db.select().from(behavioralEvents).where(eq(behavioralEvents.applicationId, h.a.IMMUNE_APP_ID));
    expect(left.map((r) => r.event.requestId)).toEqual(["fresh"]);
    expect((await h.db.db.select().from(auditEvents)).length).toBe(auditBefore);
    expect((await runRetention(h.cp.ctx)).behavioral_events).toBe(0);
  });

  it("times out abandoned verification jobs and escalates an unacknowledged incident exactly once", async () => {
    const t = h.a.IMMUNE_USER_TOKEN;
    const job = await h.call(t, "POST", "/v1/verifications", { applicationId: h.a.IMMUNE_APP_ID, kind: "remediation-verification" });
    const incident = await h.call(t, "POST", "/v1/incidents", { applicationId: h.a.IMMUNE_APP_ID, title: "Nobody looked", severity: "critical" });
    expect(await timeOutVerifications(h.cp.ctx)).toBe(0);
    expect(await escalateStaleIncidents(h.cp.ctx)).toBe(0);
    h.clock.now += 31 * 60_000;
    expect(await timeOutVerifications(h.cp.ctx)).toBe(1);
    const timedOut = await h.call(t, "GET", `/v1/verifications/${job.body.id}`);
    expect(timedOut.body).toMatchObject({ status: "timed-out", result: "inconclusive", securityTestsPass: null });
    expect((await h.call(t, "POST", `/v1/verifications/${job.body.id}/result`, { status: "completed", securityTestsPass: true })).status).toBe(409);

    expect(await escalateStaleIncidents(h.cp.ctx)).toBe(1);
    expect(await escalateStaleIncidents(h.cp.ctx)).toBe(0);
    const outbox = await h.call(t, "GET", "/v1/integrations/slack/local-outbox");
    expect(outbox.body.items.filter((m: { incidentId: string; text: string }) => m.incidentId === incident.body.id && m.text.startsWith("Unacknowledged"))).toHaveLength(1);
  });
});
