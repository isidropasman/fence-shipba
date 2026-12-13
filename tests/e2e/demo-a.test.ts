import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APP_ID, PROTECTED, UNPROTECTED, api, approveAndEnforce, demo, eventually, field, items, missing, skipBecause } from "./helpers";

/** OSV record for the advisory, as published (trimmed). Ingested through the `fixture` source, which flags it as replayed. */
const ADVISORY = {
  id: "GHSA-jf85-cpcp-j695",
  aliases: ["CVE-2019-10744"],
  summary: "Prototype Pollution in lodash",
  details: "Versions of lodash before 4.17.12 are vulnerable to Prototype Pollution. The function defaultsDeep allows a malicious user to modify the prototype of Object via {constructor: {prototype: {...}}}.",
  published: "2019-07-10T19:45:23Z",
  modified: "2024-01-01T00:00:00Z",
  database_specific: { severity: "CRITICAL", cwe_ids: ["CWE-1321", "CWE-20"] },
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }] }] }],
};

describe("Demo A — proactive vulnerability protection (SPEC §31)", () => {
  let blocked: string | null = null;
  const state: { vulnerabilityId?: string; exposureId?: string; policyId?: string; incidentId?: string } = {};
  beforeAll(async () => {
    blocked = await missing(["control-plane", "seed", "unprotected-app", "protected-app", "registered-agent"]);
    if (blocked) return;
    for (const instance of [UNPROTECTED, PROTECTED]) await demo(instance, "/__demo/reset");
    // The mitigation is scoped from what agents observed: ordinary traffic must have reached the JSON routes first.
    await demo(PROTECTED, "/__demo/scenarios/legit-check");
    await eventually(() => api("GET", `/v1/endpoints?applicationId=${APP_ID}&limit=100`), (r) => items(r.json).some((e) => e.method === "PUT" && e.route === "/settings" && JSON.stringify(e.contentTypes).includes("application/json")), 30_000);
  }, 60_000);
  // An enforcing mitigation left behind would answer the next run's controlled test in place of the policy that run creates.
  afterAll(async () => {
    if (state.policyId) await api("POST", `/v1/policies/${state.policyId}/revoke`, { reason: "e2e cleanup" });
  });

  it("1. a replayed advisory is ingested and labelled as replayed", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const ingest = await api("POST", "/v1/vulnerabilities/ingest", { source: "fixture", advisories: [ADVISORY] });
    expect(ingest.status).toBe(200);
    expect(field(ingest.json, "replayed")).toBe(true);
    const found = items((await api("GET", "/v1/vulnerabilities?q=GHSA-jf85-cpcp-j695")).json)[0];
    expect(found).toBeDefined();
    state.vulnerabilityId = String(found?.id);
  });

  it("2. the affected component is identified from the runtime inventory", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const inventory = items((await api("GET", `/v1/inventory?applicationId=${APP_ID}&q=lodash`)).json);
    expect(inventory.some((item) => item.name === "lodash" && item.version === "4.17.11")).toBe(true);
  });

  it("3. exposure is assessed for the application", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const exposures = await eventually(() => api("GET", `/v1/exposures?applicationId=${APP_ID}&vulnerabilityId=${state.vulnerabilityId}`), (r) => items(r.json).length > 0);
    state.exposureId = String(items(exposures.json)[0]?.id);
    expect(items(exposures.json)[0]).toBeDefined();
  });

  it("4. a defensive policy is generated from the mitigation knowledge table", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const proposed = await api("POST", `/v1/exposures/${state.exposureId}/propose-mitigation`);
    expect(proposed.status).toBe(200);
    expect(field(proposed.json, "policy.status")).toBe("DRAFT");
    expect(JSON.stringify(field(proposed.json, "policy.conditions"))).toContain("request.bodyKeys");
    state.policyId = String(field(proposed.json, "policy.id"));
  });

  it("5. the policy passes validation", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const validated = await api("POST", `/v1/policies/${state.policyId}/validate`);
    expect(field(validated.json, "static.ok")).toBe(true);
    expect(field(validated.json, "policy.status")).toBe("VALIDATED");
  });

  it("6. the authorized protection is deployed and active on the agent", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const deployed = await approveAndEnforce(String(state.policyId));
    expect(["active", "enforcement-verified"]).toContain(field(deployed.distribution, "state"));
  });

  it("7. the controlled security test is blocked on the protected app and reproduces on the unprotected one", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const unprotected = await demo(UNPROTECTED, "/__demo/scenarios/prototype-pollution");
    expect(field(unprotected.json, "result.reproduced")).toBe(true);
    const guarded = await demo(PROTECTED, "/__demo/scenarios/prototype-pollution");
    expect(field(guarded.json, "result")).toMatchObject({ httpStatus: 403, blockedByImmune: true, markerAfter: false, reproduced: false });
  });

  it("8. legitimate functionality keeps working", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    expect(field((await demo(PROTECTED, "/__demo/scenarios/legit-check")).json, "result.pass")).toBe(true);
  });

  it("9. an incident and an exposure record exist", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const raisedByPolicy = (r: { json: unknown }) => items(r.json).find((incident) => Array.isArray(incident.activePolicyIds) && incident.activePolicyIds.includes(state.policyId));
    const incidents = await eventually(() => api("GET", `/v1/incidents?applicationId=${APP_ID}`), (r) => raisedByPolicy(r) !== undefined);
    expect(raisedByPolicy(incidents)).toBeDefined();
    state.incidentId = String(raisedByPolicy(incidents)?.id);
    expect((await api("GET", `/v1/exposures/${state.exposureId}`)).status).toBe(200);
  });

  it("10. remediation context names the dependency upgrade", async (ctx) => {
    if (blocked) return skipBecause(ctx, blocked);
    const remediation = await api("GET", `/v1/incidents/${state.incidentId}/remediation`);
    expect(remediation.status).toBe(200);
    expect(JSON.stringify(field(remediation.json, "dependencyUpgrades"))).toContain("lodash");
  });
});
