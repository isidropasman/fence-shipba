import { verifyBundle } from "@immune/security";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ack, approvedPolicy, createHarness, type Harness, proposal, registerAgent, registerBody } from "./harness";

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h.close();
});

const user = () => h.a.IMMUNE_USER_TOKEN;
const app = () => h.a.IMMUNE_APP_ID;

describe("agent register → bundle → ack", () => {
  it("serves a signed bundle that verifies with the trusted keys from register, then 204 when nothing is newer", async () => {
    const reg = await h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/agents/register", registerBody(app(), "i-1"));
    expect(reg.status).toBe(200);
    expect(reg.body.tenantId).toBe(h.a.IMMUNE_TENANT_ID);
    expect(Object.keys(reg.body.trustedKeys).length).toBeGreaterThan(0);

    const policy = await approvedPolicy(h);
    const enforced = await h.call(user(), "POST", `/v1/policies/${policy.id}/enforce`);
    expect(enforced.status).toBe(200);

    const bundle = await h.call(h.a.IMMUNE_API_KEY, "GET", `/v1/policy-bundles/current?applicationId=${app()}&after=0&agentId=${reg.body.agentId}`);
    expect(bundle.status).toBe(200);
    const verified = verifyBundle(bundle.body, { trustedKeys: reg.body.trustedKeys, tenantId: h.a.IMMUNE_TENANT_ID, applicationId: app(), activeRevision: 0, now: Date.now(), agentVersion: "0.1.0" });
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;
    expect(verified.value.revision).toBe(enforced.body.bundleRevision);
    expect(verified.value.policies.map((p) => p.id)).toContain(policy.id);
    expect(verified.value.policies.find((p) => p.id === policy.id)?.mode).toBe("enforce");

    const tampered = { ...bundle.body, payload: Buffer.from(JSON.stringify({ ...verified.value, policies: [] })).toString("base64url") };
    expect(verifyBundle(tampered, { trustedKeys: reg.body.trustedKeys, applicationId: app(), activeRevision: 0, now: Date.now() })).toEqual({ ok: false, error: "bad-signature" });

    const rev = verified.value.revision;
    const dist = async () => (await h.call(user(), "GET", `/v1/policy-bundles/${rev}?applicationId=${app()}`)).body;
    expect((await dist()).distribution.state).toBe("distributed");
    expect((await ack(h, reg.body.agentId, rev, "received")).status).toBe(204);
    expect((await dist()).distribution.state).toBe("received");
    expect((await ack(h, reg.body.agentId, rev, "active")).status).toBe(204);
    expect((await dist()).distribution.state).toBe("active");
    expect((await ack(h, reg.body.agentId, rev, "enforcement-verified")).status).toBe(204);
    const final = await dist();
    expect(final.distribution.state).toBe("enforcement-verified");
    expect(final.agents[0].status).toBe("enforcement-verified");

    const none = await h.call(h.a.IMMUNE_API_KEY, "GET", `/v1/policy-bundles/current?applicationId=${app()}&after=${rev}`);
    expect(none.status).toBe(204);

    const second = await registerAgent(h, "i-lagging");
    expect((await dist()).distribution.state).toBe("propagation-incomplete");
    await ack(h, second, rev, "active");
    expect((await dist()).distribution.state).toBe("active");

    const inventory = await h.call(user(), "GET", `/v1/inventory?applicationId=${app()}`);
    // The runtime itself is inventory now (ecosystem "runtime"), so runtime advisories have something to match.
    expect(inventory.body.items.map((d: { name: string }) => d.name).sort()).toEqual(["express", "lodash", "node"]);
    const runtimeRow = inventory.body.items.find((d: { name: string }) => d.name === "node");
    expect(runtimeRow).toMatchObject({ version: "22.11.0", ecosystem: "runtime", source: "runtime" });
    const agents = await h.call(user(), "GET", `/v1/agents?applicationId=${app()}`);
    expect(agents.body.items).toHaveLength(2);
    expect(agents.body.items[0].status).toBe("live");
  });

  it("refuses an agent key on another application and on user routes; user tokens cannot reach agent routes", async () => {
    expect((await h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/agents/register", registerBody(h.b.IMMUNE_APP_ID, "x"))).status).toBe(404);
    expect((await h.call(h.a.IMMUNE_API_KEY, "GET", `/v1/policy-bundles/current?applicationId=${h.b.IMMUNE_APP_ID}`)).status).toBe(404);
    expect((await h.call(h.a.IMMUNE_API_KEY, "GET", "/v1/policies")).status).toBe(404);
    expect((await h.call(user(), "POST", "/v1/telemetry", {})).status).toBe(404);
    expect((await h.call(null, "GET", "/v1/policies")).status).toBe(401);
    expect((await h.call("immune_ut_not-a-real-token", "GET", "/v1/policies")).status).toBe(401);
  });

  it("rotates signing keys without ever signing with a key agents were not told about", async () => {
    const before = await h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/agents/register", registerBody(app(), "i-1"));
    const first = await h.call(user(), "POST", "/v1/policy-bundles/keys/rotate");
    expect(first.body.activated).toBeNull();
    const during = await h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/agents/register", registerBody(app(), "i-1"));
    expect(Object.keys(during.body.trustedKeys)).toContain(first.body.published);
    expect(Object.keys(during.body.trustedKeys)).toEqual(expect.arrayContaining(Object.keys(before.body.trustedKeys)));
    const second = await h.call(user(), "POST", "/v1/policy-bundles/keys/rotate");
    expect(second.body.activated).toBe(first.body.published);
    const paused = await h.call(user(), "POST", `/v1/applications/${app()}/pause`, {});
    const bundle = await h.call(h.a.IMMUNE_API_KEY, "GET", `/v1/policy-bundles/current?applicationId=${app()}&after=0`);
    expect(bundle.body.keyId).toBe(first.body.published);
    const verified = verifyBundle(bundle.body, { trustedKeys: during.body.trustedKeys, applicationId: app(), activeRevision: 0, now: Date.now() });
    expect(verified.ok && verified.value.protectionPaused).toBe(true);
    expect(verified.ok && verified.value.revision).toBe(paused.body.bundleRevision);
    await h.call(user(), "POST", `/v1/applications/${app()}/resume`, {});
  });
});

describe("policy lifecycle", () => {
  it("walks DRAFT → VALIDATED → PENDING_APPROVAL → APPROVED → SHADOW → ENFORCING → SHADOW → REVOKED and keeps versions", async () => {
    const created = await h.call(user(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal({ title: "Lifecycle" }) });
    expect(created.status).toBe(201);
    expect(created.body.status).toBe("DRAFT");
    const id = created.body.id;

    for (const verb of ["submit", "shadow", "enforce", "rollback"]) {
      const res = await h.call(user(), "POST", `/v1/policies/${id}/${verb}`, {});
      expect(res.status, verb).toBe(409);
      expect(res.body.error.code).toBe("illegal_transition");
    }
    expect((await h.call(user(), "GET", `/v1/policies/${id}`)).body.status).toBe("DRAFT");

    const validated = await h.call(user(), "POST", `/v1/policies/${id}/validate`);
    expect(validated.body.policy.status).toBe("VALIDATED");
    expect(validated.body.static.ok).toBe(true);
    expect((await h.call(user(), "POST", `/v1/policies/${id}/enforce`)).status).toBe(409);

    const submitted = await h.call(user(), "POST", `/v1/policies/${id}/submit`, {});
    expect(submitted.body.policy.status).toBe("PENDING_APPROVAL");
    expect(submitted.body.approval.policyRevision).toBe(1);
    expect((await h.call(user(), "POST", `/v1/policies/${id}/enforce`)).status).toBe(409);

    const approved = await h.call(user(), "POST", `/v1/approvals/${submitted.body.approval.id}/approve`, { actionHash: submitted.body.approval.actionHash });
    expect(approved.body.policy.status).toBe("APPROVED");

    const shadow = await h.call(user(), "POST", `/v1/policies/${id}/shadow`);
    expect(shadow.body.policy.status).toBe("SHADOW");
    expect(shadow.body.policy.mode).toBe("shadow");
    const enforce = await h.call(user(), "POST", `/v1/policies/${id}/enforce`);
    expect(enforce.body.policy.status).toBe("ENFORCING");
    expect(enforce.body.bundleRevision).toBeGreaterThan(shadow.body.bundleRevision);
    const rollback = await h.call(user(), "POST", `/v1/policies/${id}/rollback`, {});
    expect(rollback.body.policy.status).toBe("SHADOW");
    const revoked = await h.call(user(), "POST", `/v1/policies/${id}/revoke`, { reason: "test" });
    expect(revoked.body.policy.status).toBe("REVOKED");
    expect(revoked.body.bundleRevision).toBeGreaterThan(rollback.body.bundleRevision);
    expect((await h.call(user(), "POST", `/v1/policies/${id}/enforce`)).status).toBe(409);

    const versions = await h.call(user(), "GET", `/v1/policies/${id}/versions`);
    expect(versions.body.items.map((v: { status: string }) => v.status).reverse()).toEqual(["DRAFT", "VALIDATING", "VALIDATED", "PENDING_APPROVAL", "APPROVED", "SHADOW", "ENFORCING", "SHADOW", "REVOKED"]);
    const bundle = await h.call(user(), "GET", `/v1/policy-bundles/${revoked.body.bundleRevision}?applicationId=${app()}`);
    expect(bundle.body.policyIds).not.toContain(id);
  });

  it("fails validation for a policy the engine cannot compile and never lets it be submitted", async () => {
    const bad = await h.call(user(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal({ conditions: { field: "request.headers.authorization", operator: "equals", value: "x" } }) });
    expect(bad.status).toBe(201);
    const validated = await h.call(user(), "POST", `/v1/policies/${bad.body.id}/validate`);
    expect(validated.status).toBe(200);
    expect(validated.body.policy.status).toBe("VALIDATION_FAILED");
    expect(validated.body.static.issues.length).toBeGreaterThan(0);
    expect((await h.call(user(), "POST", `/v1/policies/${bad.body.id}/submit`, {})).status).toBe(409);
    expect((await h.call(user(), "POST", "/v1/policies", { applicationId: app(), proposal: { title: "no action" } })).status).toBe(400);
  });

  it("rejects approval replay, wrong action hash, and approvals for content edited after the request", async () => {
    const created = await h.call(user(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal({ title: "Replay" }) });
    const id = created.body.id;
    await h.call(user(), "POST", `/v1/policies/${id}/validate`);
    const submitted = await h.call(user(), "POST", `/v1/policies/${id}/submit`, {});
    const approval = submitted.body.approval;

    const wrong = await h.call(user(), "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: "0".repeat(64) });
    expect(wrong.status).toBe(409);
    expect(wrong.body.error.code).toBe("approval_binding_mismatch");
    expect((await h.call(user(), "GET", `/v1/policies/${id}`)).body.status).toBe("PENDING_APPROVAL");

    const [first, second] = await Promise.all([
      h.call(user(), "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: approval.actionHash }),
      h.call(user(), "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: approval.actionHash }),
    ]);
    expect([first.status, second.status].sort()).toEqual([200, 409]);
    const replay = await h.call(user(), "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: approval.actionHash });
    expect(replay.status).toBe(409);
    expect(replay.body.error.code).toBe("approval_already_decided");
    expect((await h.call(user(), "POST", `/v1/approvals/${approval.id}/reject`, {})).status).toBe(409);

    // An approval obtained for one policy cannot be presented for another.
    const other = await h.call(user(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal({ title: "Other", scope: { routes: ["/other"] } }) });
    await h.call(user(), "POST", `/v1/policies/${other.body.id}/validate`);
    const otherSubmitted = await h.call(user(), "POST", `/v1/policies/${other.body.id}/submit`, {});
    const cross = await h.call(user(), "POST", `/v1/approvals/${otherSubmitted.body.approval.id}/approve`, { actionHash: approval.actionHash });
    expect(cross.status).toBe(409);
    expect((await h.call(user(), "GET", `/v1/policies/${other.body.id}`)).body.status).toBe("PENDING_APPROVAL");

    const denied = await h.call(user(), "GET", `/v1/audit?resourceType=approval&resourceId=${approval.id}`);
    expect(denied.body.items.filter((e: { outcome: string }) => e.outcome === "denied").length).toBeGreaterThanOrEqual(2);
  });

  it("rejects unauthorized policy deployment: missing scope, read-only MCP token, other roles, and no approval", async () => {
    const mcp = h.a.IMMUNE_MCP_TOKEN;
    expect((await h.call(mcp, "GET", "/v1/policies")).status).toBe(200);
    expect((await h.call(mcp, "POST", "/v1/policies", { applicationId: app(), proposal: proposal() })).status).toBe(403);
    const { id } = await approvedPolicy(h, { title: "Deploy authz" });
    expect((await h.call(mcp, "POST", `/v1/policies/${id}/enforce`)).status).toBe(403);
    expect((await h.call(user(), "GET", `/v1/policies/${id}`)).body.status).toBe("APPROVED");

    const pending = await h.call(user(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal({ title: "Unapproved" }) });
    await h.call(user(), "POST", `/v1/policies/${pending.body.id}/validate`);
    const submitted = await h.call(user(), "POST", `/v1/policies/${pending.body.id}/submit`, {});
    expect((await h.call(mcp, "POST", `/v1/approvals/${submitted.body.approval.id}/approve`, { actionHash: submitted.body.approval.actionHash })).status).toBe(403);
    expect((await h.call(user(), "POST", `/v1/policies/${pending.body.id}/enforce`)).status).toBe(409);
    expect((await h.call(user(), "GET", `/v1/policies/${pending.body.id}`)).body.status).toBe("PENDING_APPROVAL");
    const bundles = await h.call(user(), "GET", `/v1/policy-bundles?applicationId=${app()}&limit=1`);
    expect(bundles.body.items[0].policyIds).not.toContain(pending.body.id);
  });

  it("produces strictly increasing bundle revisions under concurrent policy changes, each a full desired state", async () => {
    const ids = await Promise.all(Array.from({ length: 6 }, (_, i) => approvedPolicy(h, { title: `Concurrent ${i}`, scope: { routes: [`/c/${i}`] } })));
    const before = (await h.call(user(), "GET", `/v1/policy-bundles?applicationId=${app()}&limit=1`)).body.items[0];
    const results = await Promise.all(ids.map((p) => h.call(user(), "POST", `/v1/policies/${p.id}/enforce`)));
    expect(results.map((r) => r.status)).toEqual(Array(6).fill(200));
    const revisions = results.map((r) => r.body.bundleRevision as number).sort((x, y) => x - y);
    expect(new Set(revisions).size).toBe(6);
    expect(revisions).toEqual(Array.from({ length: 6 }, (_, i) => before.revision + 1 + i));
    let previous = new Set<string>(before.policyIds);
    for (const rev of revisions) {
      const bundle = (await h.call(user(), "GET", `/v1/policy-bundles/${rev}?applicationId=${app()}`)).body;
      const now = new Set<string>(bundle.policyIds);
      expect(now.size).toBe(previous.size + 1);
      for (const id of previous) expect(now.has(id)).toBe(true);
      previous = now;
    }
    for (const p of ids) expect(previous.has(p.id)).toBe(true);
  });
});

describe("authority", () => {
  it("defaults to ask-first, forbids on never, and enforces blast-radius limits on automatic grants", async () => {
    const check = (action: string, context = {}) => h.call(user(), "POST", "/v1/authority/check", { applicationId: app(), action, context });
    expect((await check("block-endpoints")).body.decision).toBe("needs-approval");
    expect((await check("create-pull-requests")).body.decision).toBe("forbidden");
    expect((await check("increase-monitoring")).body.decision).toBe("allowed");

    const put = await h.call(user(), "PUT", "/v1/authority", { applicationId: app(), matrix: { "block-endpoints": { mode: "automatic", limits: { maxEndpoints: 2, maxSessions: 10, minSeverity: "high", maxActionsPerHour: 2, maxDurationSeconds: 3600 } } } });
    expect(put.status).toBe(200);
    expect(put.body.matrix["block-endpoints"].source).toBe("grant");
    const okCtx = { endpoints: 2, severity: "critical", durationSeconds: 3600 };
    expect((await check("block-endpoints", okCtx)).body.decision).toBe("allowed");
    expect((await check("block-endpoints", { ...okCtx, endpoints: 3 })).body.decision).toBe("needs-approval");
    expect((await check("block-endpoints", { ...okCtx, sessions: 11 })).body.decision).toBe("needs-approval");
    expect((await check("block-endpoints", { ...okCtx, severity: "medium" })).body.decision).toBe("needs-approval");
    expect((await check("block-endpoints", { endpoints: 1 })).body.decision).toBe("needs-approval");
    expect((await check("block-endpoints", { ...okCtx, durationSeconds: 7200 })).body.decision).toBe("needs-approval");

    const quarantine = (route: string) => h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: [route] }, reason: "auto containment", severity: "critical", reviewInHours: 1 });
    const q1 = await quarantine("/auto/1");
    const q2 = await quarantine("/auto/2");
    expect([q1.status, q2.status]).toEqual([201, 201]);
    expect(q1.body.quarantine.state).toBe("QUARANTINING");
    const q3 = await quarantine("/auto/3");
    expect(q3.status).toBe(202);
    expect(q3.body.status).toBe("pending-approval");
    expect(q3.body.quarantine.state).toBe("THREAT_IDENTIFIED");
    const wide = await h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/w/1", "/w/2", "/w/3"] }, reason: "too wide", severity: "critical", reviewInHours: 1 });
    expect(wide.status).toBe(202);
    expect((await h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: {}, reason: "whole app" })).status).toBe(400);

    await h.call(user(), "PUT", "/v1/authority", { applicationId: app(), matrix: { "block-endpoints": { mode: "never" } } });
    const forbidden = await quarantine("/never");
    expect(forbidden.status).toBe(403);
    expect(forbidden.body.error.code).toBe("authority_forbidden");
    expect((await h.call(user(), "GET", `/v1/quarantines?applicationId=${app()}&limit=200`)).body.items.some((q: { scope: { routes: string[] } }) => q.scope.routes?.includes("/never"))).toBe(false);

    const grants = await h.call(user(), "GET", `/v1/authority/grants?applicationId=${app()}`);
    const live = grants.body.items.find((g: { revokedAt: number | null }) => g.revokedAt === null);
    expect((await h.call(h.a.IMMUNE_MCP_TOKEN, "POST", `/v1/authority/grants/${live.id}/revoke`)).status).toBe(403);
    expect((await h.call(user(), "POST", `/v1/authority/grants/${live.id}/revoke`)).status).toBe(200);
    expect((await check("block-endpoints")).body.decision).toBe("needs-approval");
    const audited = await h.call(user(), "GET", "/v1/audit?action=authority.authorize&limit=200");
    expect(audited.body.items.some((e: { outcome: string }) => e.outcome === "denied")).toBe(true);
  });
});

describe("quarantine", () => {
  it("is QUARANTINED only after live agents report the revision active, and restores only with all six items", async () => {
    const agentId = await registerAgent(h, "i-1");
    const lagging = await registerAgent(h, "i-lagging");
    const requested = await h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/api/invoices/:id/export"], methods: ["GET"] }, reason: "Suspected IDOR in export", reviewInHours: 1 });
    expect(requested.status).toBe(202);
    const qid = requested.body.quarantine.id;
    expect(requested.body.policy.status).toBe("PENDING_APPROVAL");
    const pendingBundle = await h.call(h.a.IMMUNE_API_KEY, "GET", `/v1/policy-bundles/current?applicationId=${app()}&after=0`);
    expect(JSON.parse(Buffer.from(pendingBundle.body.payload, "base64url").toString()).policies.some((p: { id: string }) => p.id === requested.body.policy.id)).toBe(false);

    const approved = await h.call(user(), "POST", `/v1/approvals/${requested.body.approval.id}/approve`, { actionHash: requested.body.approval.actionHash });
    expect(approved.status).toBe(200);
    expect(approved.body.quarantine.state).toBe("QUARANTINING");
    expect(approved.body.policy.status).toBe("ENFORCING");
    const get = async () => (await h.call(user(), "GET", `/v1/quarantines/${qid}`)).body;
    const rev = (await get()).bundleRevision as number;
    const bundle = await h.call(h.a.IMMUNE_API_KEY, "GET", `/v1/policy-bundles/current?applicationId=${app()}&after=0`);
    const shipped = JSON.parse(Buffer.from(bundle.body.payload, "base64url").toString()).policies.find((p: { id: string }) => p.id === approved.body.policy.id);
    expect(shipped).toMatchObject({ category: "endpoint-quarantine", mode: "enforce", action: { type: "quarantine" }, priority: 1000 });

    await ack(h, agentId, rev, "received");
    expect((await get()).state).toBe("QUARANTINING");
    await ack(h, agentId, rev, "active");
    expect((await get()).state).toBe("PARTIALLY_QUARANTINED");
    await ack(h, lagging, rev, "active");
    const quarantined = await get();
    expect(quarantined.state).toBe("QUARANTINED");
    expect(quarantined.distribution.state).toBe("active");
    const incident = (await h.call(user(), "GET", `/v1/incidents/${quarantined.incidentId}`)).body;
    expect(incident.containmentStatus).toBe("contained");

    // A passed review deadline flags the quarantine and changes nothing else.
    h.clock.now += 3 * 3_600_000;
    const overdue = await get();
    expect(overdue.reviewOverdue).toBe(true);
    expect(overdue.state).toBe("QUARANTINED");
    const early = await h.call(user(), "POST", `/v1/quarantines/${qid}/restore`);
    expect(early.status).toBe(409);
    expect(early.body.error.code).toBe("checklist_incomplete");
    expect(early.body.error.details.missing).toHaveLength(6);

    const mcp = h.a.IMMUNE_MCP_TOKEN;
    expect((await h.call(mcp, "POST", `/v1/quarantines/${qid}/restore`)).status).toBe(403);
    expect((await h.call(mcp, "PATCH", `/v1/quarantines/${qid}/checklist`, { fixImplemented: true })).status).toBe(403);
    expect((await h.call(user(), "PATCH", `/v1/quarantines/${qid}/checklist`, { restorationAuthorized: true })).status).toBe(400);

    const five = await h.call(user(), "PATCH", `/v1/quarantines/${qid}/checklist`, { fixImplemented: true, securityTestsPass: true, regressionTestsPass: true, fixedVersionDeployed: true, vulnerableInstancesDrained: true, evidence: "release 1.0.1" });
    expect(five.status).toBe(200);
    const unauthorized = await h.call(user(), "POST", `/v1/quarantines/${qid}/restore`);
    expect(unauthorized.status).toBe(409);
    expect(unauthorized.body.error.details.missing).toEqual(["restorationAuthorized"]);
    expect((await get()).state).not.toBe("RESTORED");

    const restoration = await h.call(mcp, "POST", `/v1/quarantines/${qid}/request-restoration`, {});
    expect(restoration.status).toBe(202);
    expect((await h.call(mcp, "POST", `/v1/approvals/${restoration.body.approval.id}/approve`, { actionHash: restoration.body.approval.actionHash })).status).toBe(403);
    const authorized = await h.call(user(), "POST", `/v1/approvals/${restoration.body.approval.id}/approve`, { actionHash: restoration.body.approval.actionHash });
    expect(authorized.status).toBe(200);
    expect(authorized.body.quarantine.checklist.restorationAuthorized).toBe(true);

    const restored = await h.call(user(), "POST", `/v1/quarantines/${qid}/restore`);
    expect(restored.status).toBe(200);
    expect(restored.body.quarantine.state).toBe("RESTORED");
    expect(restored.body.policy.status).toBe("REVOKED");
    const after = await h.call(user(), "GET", `/v1/policy-bundles/${restored.body.bundleRevision}?applicationId=${app()}`);
    expect(after.body.policyIds).not.toContain(restored.body.policy.id);
    expect((await h.call(user(), "POST", `/v1/quarantines/${qid}/restore`)).status).toBe(409);
  });
});

describe("telemetry and detection", () => {
  const record = (over: Record<string, unknown> = {}) => ({ timestamp: Date.now(), requestId: `r-${Math.random()}`, hook: "request", policyId: "pol_x", policyRevision: 1, category: "application", action: "deny", mode: "enforce", enforced: true, method: "GET", normalizedRoute: "/admin/export", sessionId: "s-1", ...over });

  it("rejects malformed telemetry with 4xx and never 500", async () => {
    const agentId = await registerAgent(h, "i-1");
    const base = { agentId, applicationId: app(), sentAt: Date.now(), events: [], enforcement: [], droppedEvents: 0 };
    const key = h.a.IMMUNE_API_KEY;
    const cases: unknown[] = [
      {},
      [],
      "not json",
      null,
      { ...base, events: "nope" },
      { ...base, events: [{ timestamp: "yesterday" }] },
      { ...base, droppedEvents: -1 },
      { ...base, enforcement: [{ ...record(), mode: "sometimes" }] },
      { ...base, events: Array.from({ length: 2001 }, () => ({ timestamp: 1, requestId: "r", method: "GET", normalizedRoute: "/" })) },
      { ...base, events: [{ timestamp: 1, requestId: "r", method: "GET", normalizedRoute: "/", statusCode: 1.5 }] },
      { ...base, __proto__: { polluted: true }, enforcement: [{ nested: { deep: [[[[]]]] } }] },
    ];
    for (const body of cases) {
      const res = await h.call(key, "POST", "/v1/telemetry", body);
      expect(res.status, JSON.stringify(body)?.slice(0, 80)).toBeGreaterThanOrEqual(400);
      expect(res.status).toBeLessThan(500);
      expect(res.body.error.code).toBe("validation_failed");
    }
    const raw = await h.cp.app.inject({ method: "POST", url: "/v1/telemetry", payload: '{"agentId": ', headers: { authorization: `Bearer ${key}`, "content-type": "application/json" } });
    expect(raw.statusCode).toBe(400);
    expect((await h.call(key, "POST", "/v1/telemetry", { ...base, agentId: "agt_does_not_exist" })).status).toBe(404);
    expect((await h.call(key, "POST", "/v1/telemetry", { ...base, applicationId: h.b.IMMUNE_APP_ID })).status).toBe(404);
    expect((await h.call(key, "POST", "/v1/agents/heartbeat", { agentId })).status).toBe(400);
    expect((await h.call(key, "POST", "/v1/policy-bundles/ack", { agentId, applicationId: app(), revision: 999_999, status: "active", at: 1 })).status).toBe(404);
  });

  it("caps the content types accumulated on an endpoint across telemetry batches", async () => {
    const agentId = await registerAgent(h, "i-content-types");
    const route = "/api/content-type-cap";
    for (let batch = 0; batch < 4; batch++) {
      const contentTypes = Array.from({ length: 8 }, (_, i) => `application/x-batch-${batch}-${i}`);
      const res = await h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/telemetry", { agentId, applicationId: app(), sentAt: Date.now(), events: [], enforcement: [], droppedEvents: 0, endpoints: [{ method: "POST", route, count: 1, contentTypes }, { method: "POST", route, count: 1, contentTypes: contentTypes.map((t) => `${t}-again`) }] });
      expect(res.body).toMatchObject({ accepted: { endpoints: 1 } });
      expect(res.status).toBe(202);
    }
    const listed = await h.call(user(), "GET", `/v1/endpoints?applicationId=${app()}&limit=200`);
    const stored = listed.body.items.find((e: { route: string }) => e.route === route);
    expect(stored.contentTypes).toHaveLength(8);
    expect(stored.contentTypes[0]).toBe("application/x-batch-0-0");

    const late = await h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/telemetry", { agentId, applicationId: app(), sentAt: Date.now(), events: [], enforcement: [], droppedEvents: 0, endpoints: [{ method: "POST", route, count: 1, contentTypes: ["Application/JSON; charset=utf-8", "multipart/form-data; boundary=x1", "multipart/form-data; boundary=x2", "not a media type"] }] });
    expect(late.status).toBe(202);
    const after = (await h.call(user(), "GET", `/v1/endpoints?applicationId=${app()}&limit=200`)).body.items.find((e: { route: string }) => e.route === route);
    expect(after.contentTypes).toHaveLength(8);
    expect(after.contentTypes.slice(0, 2)).toEqual(["application/json", "multipart/form-data"]);
  });

  it("stores events and endpoints, and folds repeated enforcement into one incident with one Slack message", async () => {
    const agentId = await registerAgent(h, "i-1");
    const event = (i: number) => ({ timestamp: Date.now() + i, requestId: `e-${i}`, method: "GET", normalizedRoute: "/api/projects/:id", sessionId: "s-1", userId: "u-1", role: "member", statusCode: 200 });
    const send = (enforcement: unknown[], events: unknown[] = []) => h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/telemetry", { agentId, applicationId: app(), sentAt: Date.now(), events, enforcement, droppedEvents: 3, endpoints: [{ method: "GET", route: "/api/projects/:id", count: 5 }] });
    const first = await send(Array.from({ length: 40 }, () => record({ policyId: "pol_detect" })), Array.from({ length: 10 }, (_, i) => event(i)));
    expect(first.status).toBe(202);
    expect(first.body.accepted).toEqual({ events: 10, enforcement: 40, endpoints: 1 });
    await Promise.all([send([record({ policyId: "pol_detect" })]), send([record({ policyId: "pol_detect" })]), send([record({ policyId: "pol_detect", mode: "shadow", enforced: false })])]);

    const incidents = (await h.call(user(), "GET", `/v1/incidents?applicationId=${app()}&limit=200`)).body.items.filter((i: { dedupKey: string }) => i.dedupKey.endsWith(":pol_detect"));
    expect(incidents).toHaveLength(1);
    expect(incidents[0]).toMatchObject({ state: "DETECTED", detectionSource: "runtime-policy", signalCount: 42, observedImpact: null });
    const outbox = (await h.call(user(), "GET", "/v1/integrations/slack/local-outbox?limit=200")).body.items.filter((m: { incidentId: string }) => m.incidentId === incidents[0].id);
    expect(outbox).toHaveLength(1);
    const timeline = await h.call(user(), "GET", `/v1/incidents/${incidents[0].id}/timeline`);
    expect(timeline.body.items.filter((e: { kind: string }) => e.kind === "signal")).toHaveLength(1);

    await send([record({ policyId: "pol_soft", action: "alert", riskLevel: "high", riskScore: 91, riskSignals: ["rare-transition"], sessionId: "s-risky" })]);
    const behavioral = (await h.call(user(), "GET", `/v1/incidents?applicationId=${app()}&limit=200`)).body.items.filter((i: { detectionSource: string }) => i.detectionSource === "behavioral");
    expect(behavioral).toHaveLength(1);
    expect(behavioral[0].affectedSessions).toEqual(["s-risky"]);
    const anomalies = await h.call(user(), "GET", `/v1/behavior/sessions/anomalies?applicationId=${app()}&minLevel=high`);
    expect(anomalies.body.items.map((s: { sessionId: string }) => s.sessionId)).toEqual(["s-risky"]);

    const endpoints = await h.call(user(), "GET", `/v1/endpoints?applicationId=${app()}`);
    expect(endpoints.body.items.find((e: { route: string }) => e.route === "/api/projects/:id").hits).toBe(25);
    const agent = await h.call(user(), "GET", `/v1/agents/${agentId}`);
    expect(agent.body.droppedEventsTotal).toBe(15);

    const moved = await h.call(user(), "POST", `/v1/incidents/${incidents[0].id}/transition`, { to: "INVESTIGATING" });
    expect(moved.body.state).toBe("INVESTIGATING");
    const illegal = await h.call(user(), "POST", `/v1/incidents/${incidents[0].id}/transition`, { to: "RESOLVED" });
    expect(illegal.status).toBe(409);
    const remediation = await h.call(user(), "GET", `/v1/incidents/${incidents[0].id}/remediation`);
    expect(remediation.status).toBe(200);
    expect(remediation.body.incident.id).toBe(incidents[0].id);
  });

  it("raises a behavioral incident and a risky session from plain events without any enforcement record", async () => {
    const agentId = await registerAgent(h, "i-plain-risk");
    const event = (i: number) => ({
      timestamp: Date.now() + i,
      requestId: `pe-${i}`,
      method: "POST",
      normalizedRoute: "/api/session",
      sessionId: "s-brute",
      statusCode: 401,
      riskLevel: "high",
      riskScore: 75,
      riskSignals: ["auth-failure-streak"],
    });
    const send = (events: unknown[]) => h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/telemetry", { agentId, applicationId: app(), sentAt: Date.now(), events, enforcement: [], droppedEvents: 0 });
    expect((await send(Array.from({ length: 12 }, (_, i) => event(i)))).status).toBe(202);
    await send([event(12)]);

    const behavioral = (await h.call(user(), "GET", `/v1/incidents?applicationId=${app()}&limit=200`)).body.items.filter((i: { dedupKey: string }) => i.dedupKey.endsWith(":s-brute"));
    expect(behavioral).toHaveLength(1);
    expect(behavioral[0]).toMatchObject({ detectionSource: "behavioral", severity: "high", state: "DETECTED" });
    expect(behavioral[0].affectedSessions).toEqual(["s-brute"]);
    expect(behavioral[0].affectedEndpoints).toEqual([{ method: "POST", route: "/api/session" }]);
    expect(behavioral[0].behavioralDeviations).toContain("auth-failure-streak");

    const anomalies = await h.call(user(), "GET", `/v1/behavior/sessions/anomalies?applicationId=${app()}&minLevel=high`);
    const risky = anomalies.body.items.find((s: { sessionId: string }) => s.sessionId === "s-brute");
    expect(risky).toMatchObject({ level: "high", eventCount: 13 });
    expect(risky.signals).toContain("auth-failure-streak");
  });

  it("folds an event risk reading into an existing session without resetting a batch that carries none", async () => {
    const agentId = await registerAgent(h, "i-risk-then-plain");
    const send = (events: unknown[]) => h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/telemetry", { agentId, applicationId: app(), sentAt: Date.now(), events, enforcement: [], droppedEvents: 0 });
    const plain = (i: number) => ({ timestamp: Date.now() + i, requestId: `pe2-${i}`, method: "GET", normalizedRoute: "/api/browse", sessionId: "s-plain", statusCode: 200 });
    await send([{ ...plain(0), riskLevel: "elevated", riskScore: 40, riskSignals: ["unseen-origin"] }]);
    await send([plain(1), plain(2)]);
    const anomalies = await h.call(user(), "GET", `/v1/behavior/sessions/anomalies?applicationId=${app()}&minLevel=elevated`);
    const kept = anomalies.body.items.find((s: { sessionId: string }) => s.sessionId === "s-plain");
    expect(kept).toMatchObject({ level: "elevated", eventCount: 3 });
  });
});

describe("tenant isolation", () => {
  it("returns 404 for every resource family of another tenant, and for applications outside an MCP allow-list", async () => {
    const agentId = await registerAgent(h, "i-1");
    const { id: policyId, approvalId } = await approvedPolicy(h, { title: "Isolation", scope: { routes: ["/iso"] } });
    const enforced = await h.call(user(), "POST", `/v1/policies/${policyId}/enforce`);
    const incident = await h.call(user(), "POST", "/v1/incidents", { applicationId: app(), title: "Isolation incident", severity: "low" });
    const quarantine = await h.call(user(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/iso-q"] }, reason: "isolation" });
    const verification = await h.call(user(), "POST", "/v1/verifications", { applicationId: app(), kind: "policy-validation", target: { policyId } });
    const deployments = await h.call(user(), "GET", `/v1/deployments?applicationId=${app()}`);
    const grants = await h.call(user(), "GET", `/v1/authority/grants?applicationId=${app()}`);
    const qid = quarantine.body.quarantine.id;
    const other = h.b.IMMUNE_USER_TOKEN;

    const attempts: [string, string, unknown?][] = [
      ["GET", `/v1/applications/${app()}`],
      ["PATCH", `/v1/applications/${app()}`, { name: "pwned" }],
      ["DELETE", `/v1/applications/${app()}`],
      ["GET", `/v1/applications/${app()}/status`],
      ["GET", `/v1/applications/${app()}/install`],
      ["POST", `/v1/applications/${app()}/pause`, {}],
      ["POST", `/v1/applications/${app()}/agent-keys`, {}],
      ["GET", `/v1/deployments/${deployments.body.items[0].id}`],
      ["GET", `/v1/agents/${agentId}`],
      ["POST", "/v1/inventory/import", { applicationId: app(), format: "dependencies", data: [] }],
      ["GET", `/v1/policies/${policyId}`],
      ["GET", `/v1/policies/${policyId}/versions`],
      ["POST", `/v1/policies/${policyId}/revoke`, {}],
      ["POST", `/v1/policies/${policyId}/shadow`],
      ["POST", `/v1/policies/${policyId}/validate`],
      ["POST", "/v1/policies", { applicationId: app(), proposal: proposal() }],
      ["GET", `/v1/policy-bundles?applicationId=${app()}`],
      ["GET", `/v1/policy-bundles/${enforced.body.bundleRevision}?applicationId=${app()}`],
      ["GET", `/v1/approvals/${approvalId}`],
      ["POST", `/v1/approvals/${quarantine.body.approval.id}/approve`, { actionHash: quarantine.body.approval.actionHash }],
      ["POST", `/v1/approvals/${quarantine.body.approval.id}/reject`, {}],
      ["GET", `/v1/incidents/${incident.body.id}`],
      ["GET", `/v1/incidents/${incident.body.id}/timeline`],
      ["GET", `/v1/incidents/${incident.body.id}/remediation`],
      ["POST", `/v1/incidents/${incident.body.id}/transition`, { to: "INVESTIGATING" }],
      ["POST", `/v1/incidents/${incident.body.id}/contain`, {}],
      ["POST", `/v1/incidents/${incident.body.id}/notes`, { summary: "x" }],
      ["GET", `/v1/quarantines/${qid}`],
      ["PATCH", `/v1/quarantines/${qid}/checklist`, { fixImplemented: true }],
      ["POST", `/v1/quarantines/${qid}/request-restoration`, {}],
      ["POST", `/v1/quarantines/${qid}/restore`],
      ["POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/x"] }, reason: "x" }],
      ["GET", `/v1/verifications/${verification.body.id}`],
      ["POST", `/v1/verifications/${verification.body.id}/result`, { status: "completed" }],
      ["POST", "/v1/verifications", { applicationId: app(), kind: "policy-validation" }],
      ["GET", `/v1/authority?applicationId=${app()}`],
      ["PUT", "/v1/authority", { applicationId: app(), matrix: { "block-endpoints": { mode: "automatic" } } }],
      ["POST", `/v1/authority/grants/${grants.body.items[0].id}/revoke`],
      ["POST", "/v1/authority/check", { applicationId: app(), action: "block-endpoints" }],
      ["GET", `/v1/behavior/quality?applicationId=${app()}`],
      ["GET", `/v1/workflows?applicationId=${app()}`],
      ["POST", "/v1/baselines/build", { applicationId: app() }],
      ["POST", "/v1/behavior/import", { applicationId: app(), format: "json", data: [] }],
    ];
    for (const [method, url, body] of attempts) {
      const res = await h.call(other, method as "GET", url, body);
      expect(res.status, `${method} ${url}`).toBe(404);
      expect(res.body.error.code).toBe("not_found");
    }

    for (const list of ["applications", "deployments", "agents", "inventory", "endpoints", "policies", "approvals", "incidents", "quarantines", "verifications", "exposures", "baselines", "audit", "authority/grants", "behavior/sessions/anomalies"]) {
      const res = await h.call(other, "GET", `/v1/${list}?limit=200`);
      expect(res.status, list).toBe(200);
      for (const item of res.body.items) {
        expect(item.tenantId ?? h.b.IMMUNE_TENANT_ID, list).toBe(h.b.IMMUNE_TENANT_ID);
        expect(item.applicationId ?? h.b.IMMUNE_APP_ID, list).not.toBe(app());
      }
      if (list === "applications") continue;
      const filtered = await h.call(other, "GET", `/v1/${list}?applicationId=${app()}`);
      if (filtered.status === 200) expect(filtered.body.items, list).toEqual([]);
      else expect(filtered.status, list).toBe(404);
    }
    expect((await h.call(other, "GET", "/v1/integrations/slack/local-outbox")).body.items).toEqual([]);
    expect((await h.call(user(), "GET", `/v1/policies/${policyId}`)).body.status).toBe("ENFORCING");
    expect((await h.call(user(), "GET", `/v1/quarantines/${qid}`)).body.state).toBe("THREAT_IDENTIFIED");

    const second = await h.call(user(), "POST", "/v1/applications", { name: "Second app" });
    expect(second.status).toBe(201);
    expect(second.body.agentKey).toMatch(/^immune_ak_/);
    const mcp = h.a.IMMUNE_MCP_TOKEN;
    expect((await h.call(mcp, "GET", `/v1/applications/${second.body.application.id}`)).status).toBe(404);
    expect((await h.call(mcp, "GET", `/v1/policies?applicationId=${second.body.application.id}`)).status).toBe(404);
    expect((await h.call(mcp, "GET", "/v1/applications")).body.items.map((a: { id: string }) => a.id)).toEqual([app()]);
    expect((await h.call(second.body.agentKey, "POST", "/v1/agents/register", registerBody(app(), "cross"))).status).toBe(404);
  });
});

describe("edge behaviour", () => {
  it("replays idempotent requests, rejects key reuse with a different body, paginates with cursors, and exposes ops endpoints", async () => {
    const body = { applicationId: app(), title: "Idempotent incident", severity: "low" };
    const first = await h.call(user(), "POST", "/v1/incidents", body, { "idempotency-key": "k-1" });
    const again = await h.call(user(), "POST", "/v1/incidents", body, { "idempotency-key": "k-1" });
    expect(first.status).toBe(201);
    expect(again.status).toBe(201);
    expect(again.body.id).toBe(first.body.id);
    expect(again.headers["idempotent-replay"]).toBe("true");
    const conflict = await h.call(user(), "POST", "/v1/incidents", { ...body, title: "different" }, { "idempotency-key": "k-1" });
    expect(conflict.status).toBe(409);
    expect(conflict.body.error.code).toBe("idempotency_conflict");

    const seen = new Set<string>();
    let cursor: string | null = null;
    let pages = 0;
    do {
      const page: { body: { items: { id: string }[]; nextCursor: string | null } } = await h.call(user(), "GET", `/v1/policies?limit=3${cursor ? `&cursor=${cursor}` : ""}`);
      for (const item of page.body.items) {
        expect(seen.has(item.id)).toBe(false);
        seen.add(item.id);
      }
      cursor = page.body.nextCursor;
      pages++;
    } while (cursor && pages < 50);
    expect(pages).toBeGreaterThan(1);
    expect(seen.size).toBe((await h.call(user(), "GET", "/v1/policies?limit=200")).body.items.length);
    expect((await h.call(user(), "GET", "/v1/policies?limit=0")).status).toBe(400);

    expect((await h.call(null, "GET", "/healthz")).body.status).toBe("ok");
    expect((await h.call(null, "GET", "/readyz")).body.checks.postgres).toBe("ok");
    expect((await h.cp.app.inject({ method: "GET", url: "/metrics" })).body).toContain("immune_http_responses_total");
    const openapi = await h.call(null, "GET", "/v1/openapi.json");
    expect(Object.keys(openapi.body.paths)).toEqual(expect.arrayContaining(["/v1/agents/register", "/v1/policies/{id}/enforce", "/v1/quarantines/{id}/restore", "/v1/events/stream"]));
    const missing = await h.call(user(), "GET", "/v1/nope", undefined, { "x-request-id": "req-test-1" });
    expect(missing.status).toBe(404);
    expect(missing.body.error.requestId).toBe("req-test-1");
    expect(missing.headers["x-request-id"]).toBe("req-test-1");
    const me = await h.call(h.a.IMMUNE_MCP_TOKEN, "GET", "/v1/me");
    expect(me.body).toMatchObject({ kind: "mcp", applicationIds: [app()] });
    expect(me.body.scopes.sort()).toEqual(["read", "restoration:request", "verification:request"]);
  });
});
