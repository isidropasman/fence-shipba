import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { beforeAll, describe, expect, it } from "vitest";
import { BUILDS } from "../../apps/demo-app/src/launch";
import { APP_ID, MCP_URL, PROTECTED, api, demo, eventually, field, generated, items, missing, skipBecause } from "./helpers";

async function mcp(): Promise<Client> {
  const client = new Client({ name: "immune-e2e", version: "0.1.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(MCP_URL), { requestInit: { headers: { authorization: `Bearer ${generated.IMMUNE_MCP_TOKEN ?? ""}` } } }));
  return client;
}

async function toolNamed(client: Client, pattern: RegExp): Promise<string> {
  const { tools } = await client.listTools();
  const tool = tools.find((candidate) => pattern.test(candidate.name));
  if (!tool) throw new Error(`MCP server exposes no tool matching ${pattern}; has: ${tools.map((t) => t.name).join(", ")}`);
  return tool.name;
}

describe("Demo C — endpoint quarantine and recovery (SPEC §31)", () => {
  let blocked: string | null = null;
  let mcpBlocked: string | null = null;
  const state: { incidentId?: string; quarantineId?: string; verificationId?: string; disclosed?: number } = {};
  beforeAll(async () => {
    blocked = await missing(["control-plane", "seed", "protected-app", "registered-agent"]);
    mcpBlocked = blocked ?? (await missing(["mcp"]));
    if (!blocked) await demo(PROTECTED, "/__demo/reset");
  });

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
    const quarantine = await eventually(() => api("GET", `/v1/quarantines/${state.quarantineId}`), (r) => field(r.json, "state") === "QUARANTINED");
    expect(field(quarantine.json, "state")).toBe("QUARANTINED");
  });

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
    const name = await toolNamed(client, /incident/i);
    const result = await client.callTool({ name, arguments: { incidentId: state.incidentId, applicationId: APP_ID } });
    expect(JSON.stringify(result.content)).toContain(String(state.incidentId));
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
    const name = await toolNamed(client, /verif/i);
    const requested = await client.callTool({ name, arguments: { applicationId: APP_ID, incidentId: state.incidentId, kind: "remediation-verification", target: BUILDS.fixed } });
    await client.close();
    expect(requested.isError ?? false).toBe(false);
    const job = items((await api("GET", `/v1/verifications?applicationId=${APP_ID}&incidentId=${state.incidentId}`)).json)[0];
    state.verificationId = String(job?.id);
    const { runQueuedVerification } = await import("./run-verification");
    const done = await runQueuedVerification(String(job?.id));
    expect(done, JSON.stringify(done.evidence)).toMatchObject({ result: "mitigation-verified-under-tested-conditions", securityTestsPass: true, regressionTestsPass: true });
  }, 300_000);

  it("9. the fixed deployment is identified", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    skipBecause(ctx, "needs the protected instance restarted as the fixed build (pnpm --filter @immune/demo-app start:fixed) by an orchestrating script; assert GET /v1/deployments has externalId ledgerly-2.3.1-fixed, then PATCH checklist fixedVersionDeployed + vulnerableInstancesDrained");
  });

  it("10. authorized restoration reopens the endpoint", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    skipBecause(ctx, "depends on step 9 (fixed deployment observed by the control plane) to complete the six-item checklist honestly");
  });

  it("11. the incident is resolved", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    skipBecause(ctx, "depends on step 10");
  });
});
