import { auditEvents, externalDeployments, integrations } from "@fence/db/schema";
import { and, eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SecurityEvent } from "../src/events";
import { type FakeVercel, startFakeVercel } from "./fake-vercel";
import { approvedPolicy, createHarness, type Harness } from "./harness";

const TOKEN = "vercel-secret-token";
let h: Harness;
let vercel: FakeVercel;
const events: SecurityEvent[] = [];

beforeAll(async () => {
  vercel = await startFakeVercel(TOKEN, "prj_demo");
  h = await createHarness({ externalFetch: vercel.fetch });
  h.cp.ctx.events.subscribe((e) => events.push(e));
});
afterAll(async () => {
  await h.close();
  await vercel.close();
});

const user = () => h.a.FENCE_USER_TOKEN;
const app = () => h.a.FENCE_APP_ID;
const fenceRules = () => vercel.rules.filter((r) => String(r.name).startsWith("fence-"));
const authority = (matrix: Record<string, { mode: string }>) => h.call(user(), "PUT", "/v1/authority", { applicationId: app(), matrix });
const until = async (predicate: () => boolean, ms = 3000) => {
  const deadline = Date.now() + ms;
  while (!predicate() && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
};
const audited = async (action: string, resourceId: string) => (await h.db.db.select().from(auditEvents).where(and(eq(auditEvents.action, action), eq(auditEvents.resourceId, resourceId)))).map((r) => ({ outcome: r.outcome, detail: r.detail }));

describe("external firewall integration", () => {
  it("validates credentials at connect, reports live capabilities, and never returns or logs the token", async () => {
    expect((await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: TOKEN } })).status).toBe(400);
    expect((await h.call(user(), "POST", "/v1/integrations/cloudflare/connect", { config: { token: "x", projectId: "nope" } })).status).toBe(400);
    expect((await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: TOKEN, projectId: "prj_demo", applicationId: h.b.FENCE_APP_ID } })).status).toBe(404);
    expect((await h.call(h.a.FENCE_MCP_TOKEN, "POST", "/v1/integrations/vercel/connect", { config: { token: TOKEN, projectId: "prj_demo" } })).status).toBe(403);

    const before = await h.call(user(), "GET", "/v1/integrations");
    expect(before.body.vercel).toEqual({ connected: false });

    const connected = await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: TOKEN, projectId: "prj_demo", applicationId: app() } });
    expect(connected.body).toEqual({ provider: "vercel", connected: true, verified: "read access verified; write is checked on the first rule deploy" });

    const status = await h.call(user(), "GET", "/v1/integrations");
    expect(status.body.vercel).toMatchObject({ connected: true, applicationId: app(), capabilities: { actions: ["deny", "quarantine"], permissions: ["firewall:read"], rollback: true } });
    expect(status.body.vercel.capabilities.fields).toEqual(expect.arrayContaining(["request.method", "request.path"]));
    expect(status.body.vercel.capabilities.limitations.length).toBeGreaterThan(0);
    expect(status.body.cloudflare).toEqual({ connected: false });
    expect((await h.call(user(), "GET", "/v1/integrations/vercel/status")).body).toMatchObject({ provider: "vercel", connected: true, capabilities: { actions: ["deny", "quarantine"] } });
    expect((await h.call(h.b.FENCE_USER_TOKEN, "GET", "/v1/integrations")).body.vercel).toEqual({ connected: false });

    const trail = await h.call(user(), "GET", "/v1/audit?action=integration.connect&limit=50");
    expect(JSON.stringify([connected.body, status.body, trail.body])).not.toContain(TOKEN);

    // A provider that rejects the credentials is reported as an error, not as a failure of the route.
    await h.db.db.update(integrations).set({ config: { token: "wrong", projectId: "prj_demo", applicationId: app() } }).where(and(eq(integrations.tenantId, h.a.FENCE_TENANT_ID), eq(integrations.provider, "vercel")));
    const denied = await h.call(user(), "GET", "/v1/integrations");
    expect(denied.status).toBe(200);
    expect(denied.body.vercel).toMatchObject({ connected: true, capabilities: { permissions: [] } });
    await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: TOKEN, projectId: "prj_demo", applicationId: app() } });
  });
});

describe("external enforcement lifecycle", () => {
  it("asks first by default: an approval is created instead of a rule, and approving it deploys", async () => {
    const policy = await approvedPolicy(h, { title: "Ask first", scope: { routes: ["/ask-first"], methods: ["GET"] } });
    const enforced = await h.call(user(), "POST", `/v1/policies/${policy.id}/enforce`);
    expect(enforced.status).toBe(200);
    expect(enforced.body.policy.status).toBe("ENFORCING");
    expect(enforced.body.external).toHaveLength(1);
    expect(enforced.body.external[0]).toMatchObject({ provider: "vercel", status: "pending-approval", resourceId: null });
    expect(fenceRules()).toHaveLength(0);

    const approvalId: string = enforced.body.external[0].approvalId;
    const approval = (await h.call(user(), "GET", `/v1/approvals/${approvalId}`)).body;
    expect(approval).toMatchObject({ kind: "external-deployment", action: "apply-external-waf-policies", resourceType: "policy", resourceId: policy.id, status: "pending" });

    // The edge approval is bound to its own hash and cannot be decided with the local activation hash.
    const local = (await h.call(user(), "GET", `/v1/approvals/${policy.approvalId}`)).body;
    expect((await h.call(user(), "POST", `/v1/approvals/${approvalId}/approve`, { actionHash: local.actionHash })).status).toBe(409);
    expect(fenceRules()).toHaveLength(0);

    const approved = await h.call(user(), "POST", `/v1/approvals/${approvalId}/approve`, { actionHash: approval.actionHash });
    expect(approved.status).toBe(200);
    expect(approved.body.external[0]).toMatchObject({ provider: "vercel", status: "active" });
    expect(fenceRules()).toHaveLength(1);

    // Rejecting leaves the local policy enforcing and nothing at the edge.
    const second = await approvedPolicy(h, { title: "Ask first, rejected", scope: { routes: ["/ask-first-rejected"], methods: ["GET"] } });
    const again = await h.call(user(), "POST", `/v1/policies/${second.id}/enforce`);
    const rejected = await h.call(user(), "POST", `/v1/approvals/${again.body.external[0].approvalId}/reject`, {});
    expect(rejected.status).toBe(200);
    expect(rejected.body.policy.status).toBe("ENFORCING");
    expect(rejected.body.external[0]).toMatchObject({ status: "rejected" });
    expect(fenceRules()).toHaveLength(1);

    // Stepping down while an approval is pending cancels it: nobody can approve a deployment for a policy that no longer enforces.
    const third = await approvedPolicy(h, { title: "Ask first, withdrawn", scope: { routes: ["/ask-first-withdrawn"], methods: ["GET"] } });
    const pending = await h.call(user(), "POST", `/v1/policies/${third.id}/enforce`);
    const rolledBack = await h.call(user(), "POST", `/v1/policies/${third.id}/rollback`, {});
    expect(rolledBack.body.external[0]).toMatchObject({ status: "cancelled" });
    expect((await h.call(user(), "GET", `/v1/approvals/${pending.body.external[0].approvalId}`)).body.status).toBe("expired");

    await h.call(user(), "POST", `/v1/policies/${policy.id}/revoke`, {});
    expect(fenceRules()).toHaveLength(0);
  });

  it("deploys on enforce under automatic authority, records the receipt, and rolls back on revoke", async () => {
    expect((await authority({ "apply-external-waf-policies": { mode: "automatic" } })).status).toBe(200);
    events.length = 0;
    const writes = vercel.writes;
    const policy = await approvedPolicy(h, { title: "Edge deny", scope: { routes: ["/admin/export"], methods: ["GET"] } });
    expect(vercel.writes).toBe(writes);

    const enforced = await h.call(user(), "POST", `/v1/policies/${policy.id}/enforce`);
    expect(enforced.status).toBe(200);
    expect(enforced.body.external).toHaveLength(1);
    const receipt = enforced.body.external[0];
    expect(receipt).toMatchObject({ provider: "vercel", status: "active", revision: enforced.body.policy.revision });
    expect(receipt.resourceId).toMatch(/^rule-/);
    expect(receipt.at).toBe(h.clock.now);

    const rule = fenceRules()[0];
    expect(rule).toMatchObject({ id: receipt.resourceId, active: true, action: { mitigate: { action: "deny" } } });
    expect(JSON.stringify(rule?.conditionGroup)).toContain("[eE][xX][pP][oO][rR][tT]");

    const stored = await h.db.db.select().from(externalDeployments).where(eq(externalDeployments.policyId, policy.id));
    expect(stored).toHaveLength(1);
    expect(stored[0]).toMatchObject({ tenantId: h.a.FENCE_TENANT_ID, applicationId: app(), provider: "vercel", status: "active", resourceId: receipt.resourceId });

    expect((await h.call(user(), "GET", `/v1/policies/${policy.id}`)).body.external).toEqual([receipt]);
    const listed = (await h.call(user(), "GET", `/v1/policies?applicationId=${app()}&status=ENFORCING`)).body.items.find((p: { id: string }) => p.id === policy.id);
    expect(listed.external).toEqual([receipt]);
    expect(await audited("external.deploy", policy.id)).toEqual([{ outcome: "success", detail: expect.objectContaining({ provider: "vercel", status: "active", resourceId: receipt.resourceId }) }]);
    await until(() => events.some((e) => e.type === "policy.external"));
    expect(events.filter((e) => e.type === "policy.external").map((e) => e.data)).toEqual([expect.objectContaining({ policyId: policy.id, provider: "vercel", status: "active", resourceId: receipt.resourceId })]);

    // Idempotent: reconcile confirms what is there without writing again.
    const reconciled = await h.call(user(), "POST", `/v1/policies/${policy.id}/external/reconcile`);
    expect(reconciled.status).toBe(200);
    expect(reconciled.body.external[0]).toMatchObject({ status: "active", resourceId: receipt.resourceId });
    expect(vercel.writes).toBe(writes + 1);

    // Drift made outside Fence is surfaced, never silently repaired or hidden.
    const live = fenceRules()[0];
    if (!live) throw new Error("rule missing");
    live.active = false;
    expect((await h.call(user(), "POST", `/v1/policies/${policy.id}/external/reconcile`)).body.external[0]).toMatchObject({ status: "drifted" });
    live.active = true;
    expect((await h.call(user(), "POST", `/v1/policies/${policy.id}/external/reconcile`)).body.external[0]).toMatchObject({ status: "active" });

    const revoked = await h.call(user(), "POST", `/v1/policies/${policy.id}/revoke`, { reason: "no longer needed" });
    expect(revoked.status).toBe(200);
    expect(revoked.body.policy.status).toBe("REVOKED");
    expect(revoked.body.external[0]).toMatchObject({ provider: "vercel", status: "rolled-back" });
    expect(fenceRules()).toHaveLength(0);
    expect(vercel.rules).toHaveLength(1);
    expect(await audited("external.rollback", policy.id)).toEqual([{ outcome: "success", detail: expect.objectContaining({ provider: "vercel", status: "rolled-back" }) }]);
    expect((await h.call(h.b.FENCE_USER_TOKEN, "POST", `/v1/policies/${policy.id}/external/reconcile`)).status).toBe(404);
  });

  it("rolls back when an enforcing policy steps down to shadow and deploys again when it is enforced again", async () => {
    const policy = await approvedPolicy(h, { title: "Step down", scope: { routes: ["/step-down"], methods: ["POST"] } });
    expect((await h.call(user(), "POST", `/v1/policies/${policy.id}/enforce`)).body.external[0]).toMatchObject({ status: "active" });
    const shadow = await h.call(user(), "POST", `/v1/policies/${policy.id}/rollback`, {});
    expect(shadow.body.policy.status).toBe("SHADOW");
    expect(shadow.body.external[0]).toMatchObject({ status: "rolled-back" });
    expect(fenceRules()).toHaveLength(0);
    expect((await h.call(user(), "POST", `/v1/policies/${policy.id}/enforce`)).body.external[0]).toMatchObject({ status: "active" });
    expect(fenceRules()).toHaveLength(1);
    await h.call(user(), "POST", `/v1/policies/${policy.id}/revoke`, {});
    expect(fenceRules()).toHaveLength(0);
  });

  it("records a policy the edge cannot express exactly and deploys nothing for it", async () => {
    const writes = vercel.writes;
    const policy = await approvedPolicy(h, { title: "Role scoped", scope: { routes: ["/admin/users"], roles: ["member"] } });
    const enforced = await h.call(user(), "POST", `/v1/policies/${policy.id}/enforce`);
    expect(enforced.status).toBe(200);
    expect(enforced.body.policy.status).toBe("ENFORCING");
    expect(typeof enforced.body.bundleRevision).toBe("number");
    expect(enforced.body.external).toHaveLength(1);
    expect(enforced.body.external[0]).toMatchObject({ provider: "vercel", status: "unsupported", resourceId: null });
    expect(enforced.body.external[0].reasons).toEqual(["not representable at the edge", "Runtime context required"]);
    expect(vercel.writes).toBe(writes);
    expect(fenceRules()).toHaveLength(0);
    expect(await audited("external.unsupported", policy.id)).toHaveLength(1);

    // Shadow policies are never sent to the edge at all.
    const shadow = await approvedPolicy(h, { title: "Shadow only", scope: { routes: ["/shadow-only"] }, suggestedMode: "shadow" });
    const shadowed = await h.call(user(), "POST", `/v1/policies/${shadow.id}/shadow`);
    expect(shadowed.body.policy.status).toBe("SHADOW");
    expect(shadowed.body.external).toEqual([]);
    expect(vercel.writes).toBe(writes);
  });

  it("keeps the local path working when the provider fails, records the failure, and recovers on reconcile", async () => {
    vercel.failWrites = 500;
    const policy = await approvedPolicy(h, { title: "Provider down", scope: { routes: ["/provider-down"], methods: ["GET"] } });
    const enforced = await h.call(user(), "POST", `/v1/policies/${policy.id}/enforce`);
    expect(enforced.status).toBe(200);
    expect(enforced.body.policy.status).toBe("ENFORCING");
    expect(enforced.body.external[0]).toMatchObject({ provider: "vercel", status: "failed", reasons: ["Vercel HTTP 500"] });

    const bundle = await h.call(h.a.FENCE_API_KEY, "GET", `/v1/policy-bundles/current?applicationId=${app()}&after=${enforced.body.bundleRevision - 1}`);
    expect(bundle.status).toBe(200);
    expect(JSON.parse(Buffer.from(bundle.body.payload, "base64url").toString()).policies.some((p: { id: string }) => p.id === policy.id)).toBe(true);
    expect(await audited("external.deploy", policy.id)).toEqual([{ outcome: "failed", detail: expect.objectContaining({ status: "failed", reasons: ["Vercel HTTP 500"] }) }]);

    vercel.failWrites = null;
    const reconciled = await h.call(user(), "POST", `/v1/policies/${policy.id}/external/reconcile`);
    expect(reconciled.body.external[0]).toMatchObject({ status: "active" });
    expect(fenceRules()).toHaveLength(1);

    // A failing rollback does not stop the local revoke either; it stays visible until a reconcile succeeds.
    vercel.failWrites = 503;
    const revoked = await h.call(user(), "POST", `/v1/policies/${policy.id}/revoke`, {});
    expect(revoked.status).toBe(200);
    expect(revoked.body.policy.status).toBe("REVOKED");
    expect(revoked.body.external[0]).toMatchObject({ status: "rollback-failed", reasons: ["Vercel HTTP 503"] });
    expect(fenceRules()).toHaveLength(1);
    vercel.failWrites = null;
    expect((await h.call(user(), "POST", `/v1/policies/${policy.id}/external/reconcile`)).body.external[0]).toMatchObject({ status: "rolled-back" });
    expect(fenceRules()).toHaveLength(0);
  });

  it("counts a quarantine with no live agent as contained at the edge, says so, and removes the rule on restore", async () => {
    expect((await authority({ "block-endpoints": { mode: "automatic" } })).status).toBe(200);
    const requested = await h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/api/invoices/:id/export"], methods: ["GET"] }, reason: "Suspected IDOR in export", severity: "high", confidence: 0.9 });
    expect(requested.status).toBe(201);
    const qid: string = requested.body.quarantine.id;
    expect(requested.body.policy).toMatchObject({ status: "ENFORCING", category: "endpoint-quarantine" });
    expect(requested.body.quarantine).toMatchObject({ state: "QUARANTINED", containment: "edge-only" });
    expect(requested.body.quarantine.distribution.liveAgents).toBe(0);
    expect(requested.body.quarantine.external).toHaveLength(1);
    expect(requested.body.quarantine.external[0]).toMatchObject({ provider: "vercel", status: "active" });
    expect(fenceRules()).toHaveLength(1);
    expect(JSON.stringify(fenceRules()[0]?.conditionGroup)).toContain("[iI][nN][vV][oO][iI][cC][eE][sS]/[^/]+/");
    const incident = (await h.call(user(), "GET", `/v1/incidents/${requested.body.quarantine.incidentId}`)).body;
    expect(incident).toMatchObject({ containmentStatus: "contained", state: "CONTAINED" });
    expect(await audited("quarantine.edge-contained", qid)).toEqual([{ outcome: "success", detail: expect.objectContaining({ containment: "edge-only", providers: ["vercel"] }) }]);

    expect((await h.call(user(), "PATCH", `/v1/quarantines/${qid}/checklist`, { fixImplemented: true, securityTestsPass: true, regressionTestsPass: true, fixedVersionDeployed: true, vulnerableInstancesDrained: true })).status).toBe(200);
    const restoration = await h.call(user(), "POST", `/v1/quarantines/${qid}/request-restoration`, {});
    expect((await h.call(user(), "POST", `/v1/approvals/${restoration.body.approval.id}/approve`, { actionHash: restoration.body.approval.actionHash })).status).toBe(200);
    expect(fenceRules()).toHaveLength(1);
    const restored = await h.call(user(), "POST", `/v1/quarantines/${qid}/restore`);
    expect(restored.status).toBe(200);
    expect(restored.body.quarantine).toMatchObject({ state: "RESTORED", containment: "none" });
    expect(restored.body.quarantine.external[0]).toMatchObject({ provider: "vercel", status: "rolled-back" });
    expect(fenceRules()).toHaveLength(0);
  });

  it("without an edge deployment a quarantine with no live agent still claims nothing", async () => {
    await h.call(user(), "DELETE", "/v1/integrations/vercel");
    const requested = await h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/api/reports/:id"], methods: ["GET"] }, reason: "No edge", severity: "high", confidence: 0.9 });
    expect(requested.status).toBe(201);
    expect(requested.body.quarantine).toMatchObject({ state: "QUARANTINING", containment: "unconfirmed", external: [] });
  });
});

describe("external enforcement through the approval path", () => {
  it("a quarantine approved by a human is deployed to the edge and shown as edge-only in the approval response", async () => {
    await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: TOKEN, projectId: "prj_demo" } });
    expect((await authority({ "block-endpoints": { mode: "ask-first" } })).status).toBe(200);
    const requested = await h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/api/payouts"], methods: ["POST"] }, reason: "Approved by a human" });
    expect(requested.status).toBe(202);
    expect(requested.body.quarantine).toMatchObject({ state: "THREAT_IDENTIFIED", containment: "none", external: [] });
    // Reconnecting brought the firewall back: the quarantine left without an edge rule by the previous test is picked up on this change.
    const before = fenceRules().length;
    expect(before).toBe(1);
    const approved = await h.call(user(), "POST", `/v1/approvals/${requested.body.approval.id}/approve`, { actionHash: requested.body.approval.actionHash });
    expect(approved.status).toBe(200);
    expect(approved.body.policy.status).toBe("ENFORCING");
    expect(approved.body.external[0]).toMatchObject({ provider: "vercel", status: "active" });
    expect(approved.body.quarantine).toMatchObject({ state: "QUARANTINED", containment: "edge-only" });
    expect(fenceRules()).toHaveLength(before + 1);
  });
});
