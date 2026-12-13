import { createHmac } from "node:crypto";
import { integrations } from "@immune/db/schema";
import { and, eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { postShadowReports, RULE_ACTIONS, SIMULATION_MS } from "../src/services/slack-rules";
import { type FakeVercel, startFakeVercel } from "./fake-vercel";
import { createHarness, type Harness, proposal, registerAgent } from "./harness";

const APPROVER = "U_APPROVER";
const TOKEN = "vercel-secret-token";
let h: Harness;
let vercel: FakeVercel;

beforeAll(async () => {
  vercel = await startFakeVercel(TOKEN, "prj_demo");
  h = await createHarness({ externalFetch: vercel.fetch });
  const where = and(eq(integrations.tenantId, h.a.IMMUNE_TENANT_ID), eq(integrations.provider, "slack"));
  const [row] = await h.db.db.select().from(integrations).where(where);
  if (!row) throw new Error("seed has no slack integration");
  await h.db.db.update(integrations).set({ config: { ...row.config, approverSlackUserIds: APPROVER } }).where(where);
});
afterAll(async () => {
  await h.close();
  await vercel.close();
});

const user = () => h.a.IMMUNE_USER_TOKEN;

interface Outbox {
  approvalId: string | null;
  text: string;
  blocks: { type: string; elements?: { action_id: string; value?: string }[] }[];
}

async function submitted(title: string): Promise<{ policyId: string; approvalId: string }> {
  const created = await h.call(user(), "POST", "/v1/policies", { applicationId: h.a.IMMUNE_APP_ID, proposal: proposal({ title, scope: { routes: [`/${title.replace(/\W+/g, "-").toLowerCase()}`], methods: ["GET"] } }) });
  await h.call(user(), "POST", `/v1/policies/${created.body.id}/validate`);
  const res = await h.call(user(), "POST", `/v1/policies/${created.body.id}/submit`, {});
  return { policyId: created.body.id, approvalId: res.body.approval.id };
}

const messages = async (approvalId: string): Promise<Outbox[]> => ((await h.call(user(), "GET", "/v1/integrations/slack/local-outbox?limit=200")).body.items as Outbox[]).filter((m) => m.approvalId === approvalId);

/** The value Slack would send back: taken from the button that was actually posted. */
async function buttonValue(approvalId: string, actionId: string): Promise<string> {
  for (const m of await messages(approvalId)) for (const b of m.blocks) for (const e of b.elements ?? []) if (e.action_id === actionId && e.value) return e.value;
  throw new Error(`no ${actionId} button was posted for ${approvalId}`);
}

function click(actionId: string, value: string, slackUser = APPROVER, secret = h.a.IMMUNE_SLACK_SIGNING_SECRET) {
  const raw = new URLSearchParams({ payload: JSON.stringify({ user: { id: slackUser }, actions: [{ action_id: actionId, value }] }) }).toString();
  const ts = String(Math.floor(h.clock.now / 1000));
  const signature = `v0=${createHmac("sha256", secret).update(`v0:${ts}:${raw}`).digest("hex")}`;
  return h.cp.app.inject({ method: "POST", url: "/v1/integrations/slack/interactions", payload: raw, headers: { "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": ts, "x-slack-signature": signature } });
}

const status = async (policyId: string): Promise<string> => (await h.call(user(), "GET", `/v1/policies/${policyId}`)).body.status;

describe("rule proposals in Slack", () => {
  it("posts the proposal on submit and Approve enforces it", async () => {
    const { policyId, approvalId } = await submitted("Approve me");
    const [first] = await messages(approvalId);
    expect(first?.text).toBe("Rule proposed: Approve me");
    const res = await click(RULE_ACTIONS.approve, await buttonValue(approvalId, RULE_ACTIONS.approve));
    expect(res.json()).toMatchObject({ ok: true });
    expect(await status(policyId)).toBe("ENFORCING");
    // Single use: the same click again changes nothing.
    expect((await click(RULE_ACTIONS.approve, await buttonValue(approvalId, RULE_ACTIONS.approve))).json()).toMatchObject({ ok: false, text: "Not applied: approval_already_decided" });
  });

  it("Simulate lands in SHADOW, reports once after 48 h, and Activate enforces", async () => {
    const agentId = await registerAgent(h, "i-sim");
    const { policyId, approvalId } = await submitted("Simulate me");
    await click(RULE_ACTIONS.simulate, await buttonValue(approvalId, RULE_ACTIONS.simulate));
    expect(await status(policyId)).toBe("SHADOW");

    const record = (i: number) => ({ timestamp: h.clock.now + 1000 + i, requestId: `sim-${i}`, hook: "request", policyId, policyRevision: 1, category: "application", action: "deny", mode: "shadow", enforced: false, method: "GET", normalizedRoute: "/simulate-me", sessionId: `s-${i % 2}` });
    const sent = await h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/telemetry", { agentId, applicationId: h.a.IMMUNE_APP_ID, sentAt: h.clock.now, events: [], enforcement: [record(0), record(1), record(2)], droppedEvents: 0, endpoints: [] });
    expect(sent.status).toBe(202);

    expect(await postShadowReports(h.cp.ctx)).toBe(0);
    h.clock.now += SIMULATION_MS + 60_000;
    expect(await postShadowReports(h.cp.ctx)).toBe(1);
    expect(await postShadowReports(h.cp.ctx)).toBe(0);
    const report = (await messages(approvalId)).find((m) => m.text.startsWith("Simulation finished"));
    expect(report?.text).toContain("would have matched 3 requests");

    // A non-approver cannot turn the simulation into enforcement.
    const value = await buttonValue(approvalId, RULE_ACTIONS.activate);
    expect((await click(RULE_ACTIONS.activate, value, "U_STRANGER")).json()).toMatchObject({ ok: false });
    expect(await status(policyId)).toBe("SHADOW");
    expect((await click(RULE_ACTIONS.activate, value)).json()).toMatchObject({ ok: true });
    expect(await status(policyId)).toBe("ENFORCING");
  });

  it("Reject asks for the reason first and records it", async () => {
    const { policyId, approvalId } = await submitted("Reject me");
    await click(RULE_ACTIONS.reject, await buttonValue(approvalId, RULE_ACTIONS.reject));
    expect(await status(policyId)).toBe("PENDING_APPROVAL");
    await click(RULE_ACTIONS.rejectLater, await buttonValue(approvalId, RULE_ACTIONS.rejectLater));
    expect(await status(policyId)).toBe("PENDING_APPROVAL");
    await click(RULE_ACTIONS.rejectExpected, await buttonValue(approvalId, RULE_ACTIONS.rejectExpected));
    expect(await status(policyId)).toBe("REJECTED");
    expect((await h.call(user(), "GET", `/v1/approvals/${approvalId}`)).body).toMatchObject({ status: "rejected", comment: "expected-traffic" });
  });

  it("Approve with a firewall connected asks in Slack before deploying to the edge", async () => {
    const connected = await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: TOKEN, projectId: "prj_demo", applicationId: h.a.IMMUNE_APP_ID } });
    expect(connected.status).toBe(200);
    const rules = () => vercel.rules.filter((r) => String(r.name).startsWith("immune-"));
    const { policyId, approvalId } = await submitted("Edge me");
    const res = await click(RULE_ACTIONS.approve, await buttonValue(approvalId, RULE_ACTIONS.approve));
    expect(res.json().text).toContain("vercel firewall: waiting for its own approval");
    expect(rules()).toHaveLength(0);
    const edge = (await h.call(user(), "GET", `/v1/policies/${policyId}`)).body.external[0];
    expect(edge).toMatchObject({ provider: "vercel", status: "pending-approval" });
    await click("immune.approval.approve", await buttonValue(edge.approvalId, "immune.approval.approve"));
    const deadline = Date.now() + 3000;
    while (rules().length === 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    expect(rules()).toHaveLength(1);
  });

  it("refuses unknown action ids, forged signatures and non-approvers", async () => {
    const { policyId, approvalId } = await submitted("Leave me alone");
    const value = await buttonValue(approvalId, RULE_ACTIONS.approve);
    expect((await click("immune.rule.nonsense", value)).statusCode).toBe(400);
    expect((await click("immune.rule.view", value)).statusCode).toBe(200);
    expect((await click(RULE_ACTIONS.approve, value, APPROVER, "wrong-secret")).statusCode).toBe(401);
    expect((await click(RULE_ACTIONS.approve, value, "U_STRANGER")).json()).toMatchObject({ ok: false });
    expect(await status(policyId)).toBe("PENDING_APPROVAL");
  });
});
