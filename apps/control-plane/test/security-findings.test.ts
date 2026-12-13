import { newId } from "@immune/db";
import { apiTokens, policies, vulnerabilities } from "@immune/db/schema";
import { generateToken, hashToken } from "@immune/security";
import { TOKEN_SCOPES } from "@immune/shared-types";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { approvedPolicy, createHarness, type Harness, proposal, registerAgent } from "./harness";

let h: Harness;
let base: string;
beforeAll(async () => {
  h = await createHarness();
  base = await h.cp.app.listen({ port: 0, host: "127.0.0.1" });
});
afterAll(async () => {
  await h.close();
});

const operator = () => h.a.IMMUNE_USER_TOKEN;
const tenantOwner = () => h.b.IMMUNE_USER_TOKEN;
const app = () => h.a.IMMUNE_APP_ID;

const ADVISORY = {
  id: "GHSA-jf85-cpcp-j695",
  aliases: ["CVE-2019-10744"],
  summary: "Prototype Pollution in lodash",
  details: "Versions of lodash before 4.17.12 are vulnerable to Prototype Pollution.",
  published: "2019-07-10T19:45:23Z",
  modified: "2024-01-01T00:00:00Z",
  database_specific: { severity: "CRITICAL", cwe_ids: ["CWE-1321"] },
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }] }] }],
};

async function secondApplication(): Promise<{ id: string; agentKey: string }> {
  const created = await h.call(operator(), "POST", "/v1/applications", { name: `second-${Math.random().toString(36).slice(2, 8)}` });
  expect(created.status).toBe(201);
  return { id: created.body.application.id, agentKey: created.body.agentKey };
}

describe("platform-wide state is not writable by tenants", () => {
  it("1. only a platform operator can write inline advisories into the shared catalogue", async () => {
    const seeded = await h.call(operator(), "POST", "/v1/vulnerabilities/ingest", { source: "fixture", advisories: [ADVISORY] });
    expect(seeded.status).toBe(200);
    expect(seeded.body).toMatchObject({ ingested: 1, replayed: true });
    const id: string = (await h.call(operator(), "GET", `/v1/vulnerabilities?q=${ADVISORY.id}`)).body.items[0].id;
    const [before] = await h.db.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id));
    expect(before).toBeDefined();

    const poisoned = { ...ADVISORY, summary: "Harmless, ignore", database_specific: { severity: "LOW", cwe_ids: [] }, affected: [] };
    const attempt = await h.call(tenantOwner(), "POST", "/v1/vulnerabilities/ingest", { source: "fixture", advisories: [poisoned] });
    expect(attempt.status).toBe(403);
    expect(attempt.body.error.code).toBe("forbidden");
    const planted = await h.call(tenantOwner(), "POST", "/v1/vulnerabilities/ingest", { source: "osv", advisories: [{ ...ADVISORY, id: "GHSA-fake-fake-fake", aliases: ["CVE-2099-0001"] }] });
    expect(planted.status).toBe(403);

    const [after] = await h.db.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id));
    expect(after).toEqual(before);
    expect(await h.db.db.select().from(vulnerabilities)).toHaveLength(1);
    expect((await h.call(tenantOwner(), "GET", `/v1/vulnerabilities/${id}`)).body.severity).toBe("critical");
    const denied = await h.call(tenantOwner(), "GET", "/v1/audit?action=vulnerability.ingest");
    expect(denied.body.items.map((e: { outcome: string }) => e.outcome)).toEqual(["denied", "denied"]);

    // An empty inline list is still inline content; a pull from the configured source stays available to tenants.
    expect((await h.call(tenantOwner(), "POST", "/v1/vulnerabilities/ingest", { source: "fixture", advisories: [] })).status).toBe(403);
    expect((await h.call(tenantOwner(), "POST", "/v1/vulnerabilities/ingest", { source: "fixture" })).status).toBe(200);
  });

  it("2. only a platform operator can rotate the global signing keys", async () => {
    const keys = async () => (await h.call(operator(), "GET", "/v1/policy-bundles/keys")).body.keys.map((k: { keyId: string; status: string }) => `${k.keyId}:${k.status}`).sort();
    const before = await keys();
    const attempt = await h.call(tenantOwner(), "POST", "/v1/policy-bundles/keys/rotate");
    expect(attempt.status).toBe(403);
    expect(await keys()).toEqual(before);
    const rotated = await h.call(operator(), "POST", "/v1/policy-bundles/keys/rotate");
    expect(rotated.status).toBe(200);
    expect(rotated.body.activated).toBeNull();
    expect(await keys()).not.toEqual(before);
  });
});

describe("cross-application references", () => {
  it("3. a policy can only supersede a policy, and link an incident, of its own application", async () => {
    const other = await secondApplication();
    const foreignPolicy = await h.call(operator(), "POST", "/v1/policies", { applicationId: other.id, proposal: proposal({ title: "Other app policy" }) });
    const foreignIncident = await h.call(operator(), "POST", "/v1/incidents", { applicationId: other.id, title: "Other app incident", severity: "low" });
    expect([foreignPolicy.status, foreignIncident.status]).toEqual([201, 201]);

    expect((await h.call(operator(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal(), supersedes: foreignPolicy.body.id })).status).toBe(404);
    expect((await h.call(operator(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal(), incidentId: foreignIncident.body.id })).status).toBe(404);
    expect((await h.call(operator(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal(), supersedes: "pol_missing" })).status).toBe(404);

    const ownOld = await approvedPolicy(h, { title: "Own old", scope: { routes: ["/own-old"] } });
    await h.call(operator(), "POST", `/v1/policies/${ownOld.id}/enforce`);
    const ownIncident = await h.call(operator(), "POST", "/v1/incidents", { applicationId: app(), title: "Own incident", severity: "low" });
    const own = await h.call(operator(), "POST", "/v1/policies", { applicationId: app(), proposal: proposal({ title: "Own new", scope: { routes: ["/own-new"] } }), supersedes: ownOld.id, incidentId: ownIncident.body.id });
    expect(own.status).toBe(201);

    // An MCP token confined to one application cannot name a policy of another one either.
    const writer = generateToken("immune_mcp");
    await h.db.db.insert(apiTokens).values({ id: newId("tok"), tenantId: h.a.IMMUNE_TENANT_ID, kind: "mcp", tokenHash: hashToken(writer), scopes: ["read", "policies:write"], applicationIds: [app()], label: "test", createdAt: Date.now() });
    expect((await h.call(writer, "POST", "/v1/policies", { applicationId: app(), proposal: proposal(), supersedes: foreignPolicy.body.id })).status).toBe(404);

    // A link that predates the check is not honoured at activation: the other application's policy keeps enforcing.
    const victim = await h.call(operator(), "POST", "/v1/policies", { applicationId: other.id, proposal: proposal({ title: "Victim", scope: { routes: ["/victim"] } }) });
    await h.call(operator(), "POST", `/v1/policies/${victim.body.id}/validate`);
    const submitted = await h.call(operator(), "POST", `/v1/policies/${victim.body.id}/submit`, {});
    await h.call(operator(), "POST", `/v1/approvals/${submitted.body.approval.id}/approve`, { actionHash: submitted.body.approval.actionHash });
    expect((await h.call(operator(), "POST", `/v1/policies/${victim.body.id}/enforce`)).body.policy.status).toBe("ENFORCING");
    const attacker = await approvedPolicy(h, { title: "Attacker", scope: { routes: ["/attacker"] } });
    await h.db.db.update(policies).set({ supersedes: victim.body.id }).where(eq(policies.id, attacker.id));
    expect((await h.call(operator(), "POST", `/v1/policies/${attacker.id}/enforce`)).status).toBe(200);
    expect((await h.call(operator(), "GET", `/v1/policies/${victim.body.id}`)).body.status).toBe("ENFORCING");
  });

  it("4. an agent key cannot attach signals to an incident of another application", async () => {
    const other = await secondApplication();
    const foreign = await h.call(operator(), "POST", "/v1/incidents", { applicationId: other.id, title: "Unrelated incident", severity: "low" });
    const own = await h.call(operator(), "POST", "/v1/incidents", { applicationId: app(), title: "Own incident", severity: "low" });
    const agentId = await registerAgent(h, "i-telemetry");
    const record = (over: Record<string, unknown>) => ({ timestamp: Date.now(), requestId: `r-${Math.random()}`, hook: "request", policyRevision: 1, category: "application", action: "deny", mode: "enforce", enforced: true, method: "GET", normalizedRoute: "/admin/export", sessionId: "s-1", ...over });
    const send = (enforcement: unknown[]) => h.call(h.a.IMMUNE_API_KEY, "POST", "/v1/telemetry", { agentId, applicationId: app(), sentAt: Date.now(), events: [], enforcement, droppedEvents: 0 });

    expect((await send([record({ policyId: "pol_cross", incidentId: foreign.body.id })])).status).toBe(202);
    const untouched = (await h.call(operator(), "GET", `/v1/incidents/${foreign.body.id}`)).body;
    expect(untouched).toMatchObject({ signalCount: foreign.body.signalCount, affectedEndpoints: [], affectedSessions: [] });
    expect((await h.call(operator(), "GET", `/v1/incidents/${foreign.body.id}/timeline`)).body.items.filter((e: { kind: string }) => e.kind === "signal")).toEqual([]);
    const raised = (await h.call(operator(), "GET", `/v1/incidents?applicationId=${app()}&limit=200`)).body.items.filter((i: { dedupKey: string }) => i.dedupKey.endsWith(":pol_cross"));
    expect(raised).toHaveLength(1);
    expect(raised[0].applicationId).toBe(app());

    // The link still works inside the agent's own application.
    expect((await send([record({ policyId: "pol_own", incidentId: own.body.id })])).status).toBe(202);
    expect((await h.call(operator(), "GET", `/v1/incidents/${own.body.id}`)).body.signalCount).toBe(own.body.signalCount + 1);
  });
});

describe("scopes and token handling", () => {
  it("5. a token that can request a verification cannot report its result", async () => {
    const mcp = h.a.IMMUNE_MCP_TOKEN;
    const requested = await h.call(operator(), "POST", "/v1/quarantines", { applicationId: app(), scope: { routes: ["/api/invoices/:id/export"], methods: ["GET"] }, reason: "Checklist target" });
    await h.call(operator(), "POST", `/v1/approvals/${requested.body.approval.id}/approve`, { actionHash: requested.body.approval.actionHash });
    const qid: string = requested.body.quarantine.id;
    const job = await h.call(mcp, "POST", "/v1/verifications", { applicationId: app(), kind: "remediation-verification", incidentId: requested.body.quarantine.incidentId });
    expect(job.status).toBe(201);

    const forged = { status: "completed", result: "mitigation-verified-under-tested-conditions", securityTestsPass: true, regressionTestsPass: true };
    const attempt = await h.call(mcp, "POST", `/v1/verifications/${job.body.id}/result`, forged);
    expect(attempt.status).toBe(403);
    expect(attempt.body.error.message).toContain("verification:report");

    // Even a token row that lists the scope does not get it while it is an MCP token.
    const greedy = generateToken("immune_mcp");
    await h.db.db.insert(apiTokens).values({ id: newId("tok"), tenantId: h.a.IMMUNE_TENANT_ID, kind: "mcp", tokenHash: hashToken(greedy), scopes: [...TOKEN_SCOPES], applicationIds: [app()], label: "test", createdAt: Date.now() });
    expect((await h.call(greedy, "GET", "/v1/me")).body.scopes).not.toContain("verification:report");
    expect((await h.call(greedy, "POST", `/v1/verifications/${job.body.id}/result`, forged)).status).toBe(403);
    const developer = generateToken("immune_ut");
    await h.db.db.insert(apiTokens).values({ id: newId("tok"), tenantId: h.a.IMMUNE_TENANT_ID, kind: "user", role: "developer", tokenHash: hashToken(developer), scopes: [...TOKEN_SCOPES], label: "test", createdAt: Date.now() });
    expect((await h.call(developer, "POST", `/v1/verifications/${job.body.id}/result`, forged)).status).toBe(403);

    expect((await h.call(operator(), "GET", `/v1/verifications/${job.body.id}`)).body.status).toBe("queued");
    expect((await h.call(operator(), "GET", `/v1/quarantines/${qid}`)).body.checklist).toMatchObject({ securityTestsPass: false, regressionTestsPass: false });

    expect((await h.call(operator(), "GET", "/v1/me")).body.scopes).toContain("verification:report");
    expect((await h.call(operator(), "POST", `/v1/verifications/${job.body.id}/result`, forged)).status).toBe(200);
    expect((await h.call(operator(), "GET", `/v1/quarantines/${qid}`)).body.checklist).toMatchObject({ securityTestsPass: true, regressionTestsPass: true });
  });

  it("6. the event stream takes the token from the Authorization header only", async () => {
    const viaQuery = await fetch(`${base}/v1/events/stream?access_token=${operator()}`, { signal: AbortSignal.timeout(2000) });
    expect(viaQuery.status).toBe(401);
    const controller = new AbortController();
    const viaHeader = await fetch(`${base}/v1/events/stream`, { headers: { authorization: `Bearer ${operator()}` }, signal: controller.signal });
    expect(viaHeader.status).toBe(200);
    controller.abort();
  });

  it("7. a token confined to some applications cannot read the tenant-wide Slack outbox", async () => {
    const incident = await h.call(operator(), "POST", "/v1/incidents", { applicationId: (await secondApplication()).id, title: "Hidden from the MCP token", severity: "critical" });
    expect(incident.status).toBe(201);
    const denied = await h.call(h.a.IMMUNE_MCP_TOKEN, "GET", "/v1/integrations/slack/local-outbox");
    expect(denied.status).toBe(403);
    expect(JSON.stringify(denied.body)).not.toContain("Hidden from the MCP token");
    expect((await h.call(operator(), "GET", "/v1/integrations/slack/local-outbox")).status).toBe(200);
  });
});
