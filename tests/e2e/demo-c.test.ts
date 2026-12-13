import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { BUILDS } from "../../apps/demo-app/src/launch";
import { APP_ID, MCP_URL, PROTECTED, api, demo, eventually, field, generated, items, missing, restartProtected, skipBecause } from "./helpers";

async function mcp(): Promise<Client> {
  const client = new Client({ name: "immune-e2e", version: "0.1.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(MCP_URL), { requestInit: { headers: { authorization: `Bearer ${generated.IMMUNE_MCP_TOKEN ?? ""}` } } }));
  return client;
}

describe("Demo C — endpoint quarantine and recovery (SPEC §31)", () => {
  let blocked: string | null = null;
  let mcpBlocked: string | null = null;
  const state: { incidentId?: string; quarantineId?: string; verificationId?: string; disclosed?: number } = {};
  beforeAll(async () => {
    blocked = await missing(["control-plane", "seed", "protected-app"]);
    // A previous run leaves :4202 on the fixed build; the violation in step 1 needs the affected one.
    if (!blocked && field((await demo(PROTECTED, "/__demo/status")).json, "app.fixed") === true) await restartProtected("affected");
    blocked ??= await missing(["registered-agent"]);
    mcpBlocked = blocked ?? (await missing(["mcp"]));
    if (!blocked) await demo(PROTECTED, "/__demo/reset");
  }, 60_000);
  // Demos A and B expect the affected build on :4202.
  afterAll(async () => {
    if (!blocked && field((await demo(PROTECTED, "/__demo/status")).json, "app.fixed") === true) await restartProtected("affected");
  }, 60_000);

  it("1. a controlled security violation happens on the affected build", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const run = await demo(PROTECTED, "/__demo/scenarios/cross-tenant-export");
    expect(field(run.json, "result.violated")).toBe(true);
    state.disclosed = Number(field(run.json, "result.disclosedRecords"));
  });

  it("2. an incident is created", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const created = await api("POST", "/v1/incidents", { applicationId: APP_ID, title: "Cross-tenant invoice export", severity: "high", potentialImpact: `${state.disclosed} synthetic invoices of another tenant returned`, affectedEndpoints: [{ method: "POST", route: "/invoices/export" }] });
    expect(created.status).toBe(201);
    state.incidentId = String(field(created.json, "id"));
  });

  it("3. the endpoint is quarantined and the agents confirm it", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const contained = await api("POST", `/v1/incidents/${state.incidentId}/contain`, { reason: "tenant boundary violation", reviewInHours: 4 });
    expect([201, 202]).toContain(contained.status);
    const approvalId = field(contained.json, "approval.id");
    if (typeof approvalId === "string") expect((await api("POST", `/v1/approvals/${approvalId}/approve`, { actionHash: field(contained.json, "approval.actionHash") })).status).toBe(200);
    state.quarantineId = String(field(contained.json, "quarantine.id"));
    const quarantine = await eventually(() => api("GET", `/v1/quarantines/${state.quarantineId}`), (r) => field(r.json, "state") === "QUARANTINED", 120_000);
    expect(field(quarantine.json, "state")).toBe("QUARANTINED");
  }, 150_000);

  it("4+5. the quarantined endpoint is denied while other endpoints keep working", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const run = await demo(PROTECTED, "/__demo/scenarios/cross-tenant-export");
    expect(field(run.json, "result")).toMatchObject({ httpStatus: 503, blockedByImmune: true, violated: false, unaffectedEndpointStatus: 200 });
    expect(field(run.json, "result.retryAfter")).not.toBeNull();
    // Blocking future requests does not undo the earlier disclosure: the record stays.
    expect(field((await demo(PROTECTED, "/__demo/status")).json, "counters.crossTenantRecordsDisclosed")).toBe(state.disclosed);
  });

  it("6. incident context is retrieved through MCP", async (ctx) => {
    if (mcpBlocked) return skipBecause(ctx, mcpBlocked);
    const client = await mcp();
    const incident = await client.callTool({ name: "get_incident", arguments: { incidentId: state.incidentId } });
    expect(incident.isError ?? false, JSON.stringify(incident.content)).toBe(false);
    expect(JSON.stringify(incident.content)).toContain(String(state.incidentId));
    const plan = await client.callTool({ name: "get_remediation_plan", arguments: { incidentId: state.incidentId } });
    expect(plan.isError ?? false, JSON.stringify(plan.content)).toBe(false);
    expect(JSON.stringify(plan.content)).toContain("/invoices/export");
    await client.close();
  });

  it("7. a remediation change is prepared (remediation context names the endpoint and the checks)", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const remediation = await api("GET", `/v1/incidents/${state.incidentId}/remediation`);
    expect(JSON.stringify(field(remediation.json, "affectedEndpoints"))).toContain("/invoices/export");
    expect(Array.isArray(field(remediation.json, "verificationRequirements"))).toBe(true);
    expect((await api("PATCH", `/v1/quarantines/${state.quarantineId}/checklist`, { fixImplemented: true, evidence: `build ${BUILDS.fixed.appVersion}` })).status).toBe(200);
  });

  it("8. security and regression verification is requested through MCP and executed by AppClone", async (ctx) => {
    if (mcpBlocked) return skipBecause(ctx, mcpBlocked);
    const client = await mcp();
    const requested = await client.callTool({ name: "request_patch_verification", arguments: { incidentId: state.incidentId, ...BUILDS.fixed } });
    await client.close();
    expect(requested.isError ?? false, JSON.stringify(requested.content)).toBe(false);
    const job = items((await api("GET", `/v1/verifications?applicationId=${APP_ID}&incidentId=${state.incidentId}`)).json)[0];
    state.verificationId = String(job?.id);
    const { runQueuedVerification } = await import("./run-verification");
    const done = await runQueuedVerification(String(job?.id));
    expect(done, JSON.stringify(done.evidence)).toMatchObject({ result: "mitigation-verified-under-tested-conditions", securityTestsPass: true, regressionTestsPass: true });
  }, 300_000);

  it("9. the fixed deployment is identified", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    await restartProtected("fixed");
    const deployments = await eventually(() => api("GET", `/v1/deployments?applicationId=${APP_ID}`), (r) => items(r.json).some((d) => d.externalId === BUILDS.fixed.deploymentId && Number(d.agentCount) > 0));
    const fixed = items(deployments.json).find((d) => d.externalId === BUILDS.fixed.deploymentId);
    expect(fixed).toMatchObject({ appVersion: BUILDS.fixed.appVersion });
    expect(Number(fixed?.agentCount)).toBeGreaterThan(0);
    expect(field((await demo(PROTECTED, "/__demo/status")).json, "app")).toMatchObject({ fixed: true, deploymentId: BUILDS.fixed.deploymentId });
    // Drained = the control plane no longer sees a live agent on the affected deployment (agents stop being live 90 s after their last sync).
    const affected = items(deployments.json).find((d) => d.externalId === BUILDS.affected.deploymentId);
    const live = await eventually(() => api("GET", `/v1/agents?applicationId=${APP_ID}&status=live`), (r) => r.status === 200 && !items(r.json).some((a) => a.deploymentId === affected?.id), 120_000);
    expect(items(live.json).some((a) => a.deploymentId === affected?.id)).toBe(false);
    expect(items(live.json).some((a) => a.deploymentId === fixed?.id)).toBe(true);
    const checklist = await api("PATCH", `/v1/quarantines/${state.quarantineId}/checklist`, { fixedVersionDeployed: true, vulnerableInstancesDrained: true, evidence: `deployment ${BUILDS.fixed.deploymentId} live; no live agent on ${BUILDS.affected.deploymentId}` });
    expect(checklist.status).toBe(200);
  }, 180_000);

  it("10. authorized restoration reopens the endpoint", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    // The new agent starts under the quarantine bundle: the endpoint stays closed until restoration is authorized.
    const before = await demo(PROTECTED, "/__demo/scenarios/cross-tenant-export");
    expect(field(before.json, "result")).toMatchObject({ httpStatus: 503, blockedByImmune: true });
    const requested = await api("POST", `/v1/quarantines/${state.quarantineId}/request-restoration`, { note: "e2e: fixed build verified and deployed" });
    expect(requested.status).toBe(202);
    expect(field(requested.json, "missing")).toEqual(["restorationAuthorized"]);
    const approved = await api("POST", `/v1/approvals/${field(requested.json, "approval.id")}/approve`, { actionHash: field(requested.json, "approval.actionHash"), comment: "e2e restoration" });
    expect(approved.status, JSON.stringify(approved.json)).toBe(200);
    const current = await api("GET", `/v1/quarantines/${state.quarantineId}`);
    if (field(current.json, "state") !== "RESTORED") {
      const restored = await api("POST", `/v1/quarantines/${state.quarantineId}/restore`);
      expect(restored.status, JSON.stringify(restored.json)).toBe(200);
    }
    expect(field((await api("GET", `/v1/quarantines/${state.quarantineId}`)).json, "state")).toBe("RESTORED");
    const after = await eventually(() => demo(PROTECTED, "/__demo/scenarios/cross-tenant-export"), (r) => field(r.json, "result.blockedByImmune") === false);
    // Reopened and fixed: the application itself now refuses the cross-tenant request.
    expect(field(after.json, "result")).toMatchObject({ httpStatus: 403, blockedByImmune: false, violated: false, disclosedRecords: 0 });
    expect(field((await demo(PROTECTED, "/__demo/scenarios/legit-check")).json, "result.pass")).toBe(true);
  }, 90_000);

  it("11. the incident is resolved", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const path = ["REMEDIATING", "VERIFYING", "RESOLVED"];
    let incident = await api("GET", `/v1/incidents/${state.incidentId}`);
    for (const to of path.slice(path.indexOf(String(field(incident.json, "state"))) + 1)) {
      incident = await api("POST", `/v1/incidents/${state.incidentId}/transition`, { to, note: "e2e" });
      expect(incident.status, JSON.stringify(incident.json)).toBe(200);
    }
    expect(field(incident.json, "state")).toBe("RESOLVED");
  });
});
