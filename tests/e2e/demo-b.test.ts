import { beforeAll, describe, expect, it } from "vitest";
import { generateDataset } from "../fixtures/behavior/generate";
import { APP_ID, PROTECTED, api, approveAndEnforce, demo, eventually, field, items, missing, skipBecause } from "./helpers";

describe("Demo B — authenticated suspicious behavior (SPEC §31)", () => {
  let blocked: string | null = null;
  const state: { baselineId?: string; policyId?: string; sessionId?: string; incidentId?: string } = {};
  beforeAll(async () => {
    blocked = await missing(["control-plane", "seed", "protected-app", "registered-agent"]);
    if (!blocked) await demo(PROTECTED, "/__demo/reset");
  });

  it("1. historical logs are ingested with a quality report", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const { events, split } = generateDataset();
    const history = events.filter((event) => event.timestamp < split).map((event) => JSON.stringify(event)).join("\n");
    const imported = await api("POST", "/v1/behavior/import", { applicationId: APP_ID, format: "ndjson", data: history });
    expect(imported.status).toBe(201);
    expect(Number(field(imported.json, "accepted"))).toBeGreaterThan(1000);
  });

  it("2. workflows are discovered from the events", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const workflows = await api("GET", `/v1/workflows?applicationId=${APP_ID}`);
    expect(field(workflows.json, "model")).not.toBeNull();
    expect(JSON.stringify(field(workflows.json, "model"))).toContain("export");
  });

  it("3. a role-based baseline is built and promoted", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const built = await api("POST", "/v1/baselines/build", { applicationId: APP_ID, windowDays: 400 });
    expect(built.status).toBe(201);
    state.baselineId = String(field(built.json, "id"));
    expect(Object.keys((field(built.json, "profile.cohorts") ?? {}) as object)).toEqual(expect.arrayContaining(["human:accountant", "human:admin"]));
    expect((await api("POST", `/v1/baselines/${state.baselineId}/promote`)).status).toBe(200);
  });

  it("4. behavioral rules are recommended from the baseline", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const proposals = await api("POST", `/v1/baselines/${state.baselineId}/proposals`);
    const policies = field(proposals.json, "policies");
    expect(Array.isArray(policies) && policies.length).toBeGreaterThan(0);
    const intervening = (Array.isArray(policies) ? policies : []).find((policy) => field(policy, "action.type") !== "observe") ?? field(policies, "0");
    state.policyId = String(field(intervening, "id"));
  });

  it("5. the customer approves the rule", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    expect(field((await api("POST", `/v1/policies/${state.policyId}/validate`)).json, "policy.status")).toBe("VALIDATED");
    const submitted = await api("POST", `/v1/policies/${state.policyId}/submit`, {});
    const approvalId = field(submitted.json, "approval.id");
    if (typeof approvalId === "string") expect((await api("POST", `/v1/approvals/${approvalId}/approve`, { actionHash: field(submitted.json, "approval.actionHash") })).status).toBe(200);
    expect(["APPROVED", "SHADOW", "ENFORCING"]).toContain(field((await api("GET", `/v1/policies/${state.policyId}`)).json, "status"));
  });

  it("6. shadow evaluation records matches without intervening on normal traffic", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    if (field((await api("GET", `/v1/policies/${state.policyId}`)).json, "status") === "APPROVED") expect((await api("POST", `/v1/policies/${state.policyId}/shadow`)).status).toBe(200);
    const traffic = await demo(PROTECTED, "/__demo/scenarios/legit-traffic", { sessions: 10 });
    expect(field(traffic.json, "result.blockedByImmune")).toBe(0);
  });

  it("7+8. the controlled anomalous session is detected and an authorized intervention happens", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    await approveAndEnforce(String(state.policyId));
    const run = await demo(PROTECTED, "/__demo/scenarios/anomalous-session");
    state.sessionId = String(field(run.json, "result.sessionId"));
    expect(field(run.json, "result.firstInterventionAt")).not.toBeNull();
    const anomalies = await eventually(() => api("GET", `/v1/behavior/sessions/anomalies?applicationId=${APP_ID}`), (r) => items(r.json).length > 0);
    expect(items(anomalies.json).length).toBeGreaterThan(0);
  });

  it("9. Slack is notified (local outbox)", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const outbox = await eventually(() => api("GET", "/v1/integrations/slack/local-outbox?limit=20"), (r) => items(r.json).some((message) => typeof message.incidentId === "string"));
    expect(items(outbox.json).some((message) => typeof message.incidentId === "string")).toBe(true);
  });

  it("10. a structured incident exists", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const incident = items((await api("GET", `/v1/incidents?applicationId=${APP_ID}`)).json)[0];
    expect(incident).toMatchObject({ state: expect.any(String), severity: expect.any(String) });
    expect(items((await api("GET", `/v1/incidents/${incident?.id}/timeline`)).json).length).toBeGreaterThan(0);
  });
});
