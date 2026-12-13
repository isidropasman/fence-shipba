import { newId } from "@immune/db";
import { enforcementRecords, exposures, policies, ruleFeedback, ruleTemplates, vulnerabilities } from "@immune/db/schema";
import { PolicyProposalSchema } from "@immune/policy-schema";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDraft } from "../src/services/policies";
import { createHarness, type Harness, proposal } from "./harness";

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h.close();
});

type Seed = Harness["a"];

async function enforcing(seed: Seed, body: Record<string, unknown>): Promise<string> {
  const t = seed.IMMUNE_USER_TOKEN;
  const created = await h.call(t, "POST", "/v1/policies", body);
  expect(created.status).toBe(201);
  return enforceExisting(seed, created.body.id);
}

async function enforceExisting(seed: Seed, id: string): Promise<string> {
  const t = seed.IMMUNE_USER_TOKEN;
  const validated = await h.call(t, "POST", `/v1/policies/${id}/validate`);
  expect(validated.body.policy.status).toBe("VALIDATED");
  const submitted = await h.call(t, "POST", `/v1/policies/${id}/submit`, {});
  expect(submitted.status).toBe(200);
  const approval = submitted.body.approval;
  expect((await h.call(t, "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: approval.actionHash })).status).toBe(200);
  const enforced = await h.call(t, "POST", `/v1/policies/${id}/enforce`);
  expect(enforced.status).toBe(200);
  expect(enforced.body.policy.status).toBe("ENFORCING");
  return id;
}

const blockedRequest = (seed: Seed, policyId: string) =>
  h.db.db.insert(enforcementRecords).values({ tenantId: seed.IMMUNE_TENANT_ID, applicationId: seed.IMMUNE_APP_ID, agentId: "agt_test", ts: h.clock.now, policyId, policyRevision: 1, mode: "enforce", enforced: true, action: "deny", sessionId: null, requestId: newId("req"), record: {}, expiresAt: h.clock.now + 86_400_000 });

describe("rule feedback and learned confidence", () => {
  const route = (n: number) => ({ applicationId: h.a.IMMUNE_APP_ID, proposal: proposal({ scope: { routes: [`/learn/export-${n}`], methods: ["GET"] } }) });

  it("leaves confidence untouched while the rule class has no history", async () => {
    const created = await h.call(h.a.IMMUNE_USER_TOKEN, "POST", "/v1/policies", route(0));
    expect(created.status).toBe(201);
    expect(created.body.mode).toBe("enforce");
    expect(created.body.learning).toMatchObject({ baseConfidence: 0.9, learnedConfidence: 0.9, disposition: "eligible", feedback: { falsePositive: 0, rollback: 0, truePositive: 0 } });
    expect(created.body.learning.ruleClass).not.toContain("/learn/export-0");
    expect(created.body.shadowImpact).toMatchObject({ available: false, wouldBlockLegitimate: null });
  });

  it("demotes the rule class to recommend-only after operators revert it, for that tenant only", async () => {
    const t = h.a.IMMUNE_USER_TOKEN;
    const first = await enforcing(h.a, route(1));
    expect((await h.call(t, "POST", `/v1/policies/${first}/rollback`, {})).status).toBe(200);
    const afterOne = await h.call(t, "GET", `/v1/policies/${first}`);
    expect(afterOne.body.learning).toMatchObject({ learnedConfidence: 0.6, disposition: "eligible", feedback: { rollback: 1 } });

    const second = await enforcing(h.a, route(2));
    const marked = await h.call(t, "POST", `/v1/policies/${second}/feedback`, { outcome: "false_positive" });
    expect(marked.status).toBe(201);
    expect(marked.body.learning).toMatchObject({ learnedConfidence: 0.45, disposition: "recommend-only", feedback: { falsePositive: 1, rollback: 1 } });

    const rows = await h.db.db.select().from(ruleFeedback).where(eq(ruleFeedback.tenantId, h.a.IMMUNE_TENANT_ID));
    expect(rows.map((r) => r.outcome).sort()).toEqual(["false_positive", "rollback"]);
    expect(JSON.stringify(rows)).not.toContain("/learn/export");

    const next = await h.call(t, "POST", "/v1/policies", route(3));
    expect(next.status).toBe(201);
    expect(next.body.mode).toBe("shadow");
    expect(next.body.learning.disposition).toBe("recommend-only");

    const other = await h.call(h.b.IMMUNE_USER_TOKEN, "POST", "/v1/policies", { applicationId: h.b.IMMUNE_APP_ID, proposal: proposal({ scope: { routes: ["/learn/export-1"], methods: ["GET"] } }) });
    expect(other.body.mode).toBe("enforce");
    expect(other.body.learning).toMatchObject({ learnedConfidence: 0.9, disposition: "eligible" });
  });

  it("never approves a recommend-only rule automatically, even under a standing automatic grant", async () => {
    const t = h.a.IMMUNE_USER_TOKEN;
    const granted = await h.call(t, "PUT", "/v1/authority", { applicationId: h.a.IMMUNE_APP_ID, matrix: { "block-endpoints": { mode: "automatic", limits: { maxEndpoints: 5 } } } });
    expect(granted.status).toBe(200);
    const control = await h.call(h.b.IMMUNE_USER_TOKEN, "PUT", "/v1/authority", { applicationId: h.b.IMMUNE_APP_ID, matrix: { "block-endpoints": { mode: "automatic", limits: { maxEndpoints: 5 } } } });
    expect(control.status).toBe(200);
    const eligible = await h.call(h.b.IMMUNE_USER_TOKEN, "POST", "/v1/policies", { applicationId: h.b.IMMUNE_APP_ID, proposal: proposal({ scope: { routes: ["/learn/export-4"], methods: ["GET"] } }) });
    await h.call(h.b.IMMUNE_USER_TOKEN, "POST", `/v1/policies/${eligible.body.id}/validate`);
    const auto = await h.call(h.b.IMMUNE_USER_TOKEN, "POST", `/v1/policies/${eligible.body.id}/submit`, {});
    expect(auto.body.policy.status).toBe("APPROVED");
    expect((await h.call(h.b.IMMUNE_USER_TOKEN, "PUT", "/v1/authority", { applicationId: h.b.IMMUNE_APP_ID, matrix: { "block-endpoints": { mode: "ask-first" } } })).status).toBe(200);
    const created = await h.call(t, "POST", "/v1/policies", route(4));
    await h.call(t, "POST", `/v1/policies/${created.body.id}/validate`);
    const submitted = await h.call(t, "POST", `/v1/policies/${created.body.id}/submit`, {});
    expect(submitted.status).toBe(200);
    expect(submitted.body.policy.status).toBe("PENDING_APPROVAL");
    expect(submitted.body.approval).not.toBeNull();
    expect(submitted.body.learning.disposition).toBe("recommend-only");
    expect((await h.call(t, "PUT", "/v1/authority", { applicationId: h.a.IMMUNE_APP_ID, matrix: { "block-endpoints": { mode: "ask-first" } } })).status).toBe(200);
  });

  it("answers 404 for another tenant's policy", async () => {
    const mine = await h.call(h.a.IMMUNE_USER_TOKEN, "POST", "/v1/policies", route(5));
    expect((await h.call(h.b.IMMUNE_USER_TOKEN, "POST", `/v1/policies/${mine.body.id}/feedback`, { outcome: "false_positive" })).status).toBe(404);
    expect((await h.call(h.b.IMMUNE_USER_TOKEN, "POST", `/v1/policies/${mine.body.id}/promote-template`)).status).toBe(404);
  });
});

describe("cross-tenant rule templates", () => {
  const CVE = "CVE-2099-0001";
  const advisoryProposal = (routes: string[]) => proposal({ category: "global-vulnerability", title: "Block oversized multipart upload", scope: { routes, methods: ["POST"] }, conditions: { field: "request.contentType", operator: "starts-with", value: "multipart/form-data" } });
  const advisoryRule = (seed: Seed) => ({ applicationId: seed.IMMUNE_APP_ID, source: { kind: "global-intelligence", generatedBy: "deterministic", ref: CVE }, proposal: advisoryProposal(["/tenant-a/private-upload"]) });
  /** The same call `POST /v1/exposures/:id/propose-mitigation` makes: the only way a draft gets advisory provenance. */
  const derivedDraft = async (seed: Seed, ref: string, routes: string[]): Promise<string> => {
    const created = await createDraft(h.cp.ctx, h.db.db, { tenantId: seed.IMMUNE_TENANT_ID, applicationId: seed.IMMUNE_APP_ID, proposal: PolicyProposalSchema.parse(advisoryProposal(routes)), source: { kind: "global-intelligence", generatedBy: "deterministic", ref }, provenance: {}, origin: "vulnerability-mitigation", actor: { type: "user", id: "usr_test" } });
    if (!created.ok) throw new Error(`derive draft: ${JSON.stringify(created.error)}`);
    return created.value.id;
  };
  const template = async (id: string) => (await h.db.db.select().from(ruleTemplates).where(eq(ruleTemplates.id, id)))[0];
  let templateId = "";
  let adoptedByB = "";

  it("refuses a server-only origin in a client-created policy", async () => {
    const forged = await h.call(h.b.IMMUNE_USER_TOKEN, "POST", "/v1/policies", { ...advisoryRule(h.b), applicationId: h.b.IMMUNE_APP_ID });
    expect(forged.status).toBe(400);
    for (const kind of ["behavioral-learning", "incident-response", "system"]) {
      expect((await h.call(h.b.IMMUNE_USER_TOKEN, "POST", "/v1/policies", { applicationId: h.b.IMMUNE_APP_ID, source: { kind, generatedBy: "deterministic" }, proposal: proposal() })).status).toBe(400);
    }
    expect((await h.db.db.select().from(policies).where(eq(policies.tenantId, h.b.IMMUNE_TENANT_ID))).filter((r) => r.category === "global-vulnerability")).toEqual([]);
  });

  it("promotes only a rule that enforced, blocked a real request and has no false positive", async () => {
    const t = h.a.IMMUNE_USER_TOKEN;
    await h.db.db.insert(vulnerabilities).values({ id: CVE, aliases: [], packages: ["busboy"], data: {}, createdAt: h.clock.now, updatedAt: h.clock.now });
    const id = await enforceExisting(h.a, await derivedDraft(h.a, CVE, ["/tenant-a/private-upload"]));
    const early = await h.call(t, "POST", `/v1/policies/${id}/promote-template`);
    expect(early.status).toBe(422);
    expect(early.body.error.code).toBe("not_promotable");

    await blockedRequest(h.a, id);
    await blockedRequest(h.a, id);
    const promoted = await h.call(t, "POST", `/v1/policies/${id}/promote-template`);
    expect(promoted.status).toBe(200);
    expect(promoted.body.counted).toBe(true);
    expect(promoted.body.template).toMatchObject({ vulnerabilityId: CVE, evidence: { tenantsValidated: 1, blockedCount: 2, fpCount: 0 }, confidence: 0.6 });
    templateId = promoted.body.template.id;

    const again = await h.call(t, "POST", `/v1/policies/${id}/promote-template`);
    expect(again.body.counted).toBe(false);
    expect(again.body.template.evidence.tenantsValidated).toBe(1);

    const customer = await enforcing(h.a, { applicationId: h.a.IMMUNE_APP_ID, proposal: proposal({ scope: { routes: ["/tenant-a/other"], methods: ["DELETE"] } }) });
    await blockedRequest(h.a, customer);
    const refused = await h.call(t, "POST", `/v1/policies/${customer}/promote-template`);
    expect(refused.status).toBe(422);
    expect(refused.body.error.message).toContain("public advisory");
  });

  it("stores the template without any tenant data", async () => {
    const [row] = await h.db.db.select().from(ruleTemplates).where(eq(ruleTemplates.id, templateId));
    const stored = JSON.stringify(row);
    expect(stored).not.toContain(h.a.IMMUNE_TENANT_ID);
    expect(stored).not.toContain(h.a.IMMUNE_APP_ID);
    expect(stored).not.toContain("/tenant-a/private-upload");
  });

  it("offers the template to another tenant with a matching exposure, as a proposal only", async () => {
    const tb = h.b.IMMUNE_USER_TOKEN;
    expect((await h.call(tb, "GET", `/v1/rule-templates?applicationId=${h.b.IMMUNE_APP_ID}`)).body.items).toEqual([]);
    expect((await h.call(tb, "POST", `/v1/rule-templates/${templateId}/adopt`, { applicationId: h.b.IMMUNE_APP_ID })).status).toBe(409);

    const exposureId = newId("exp");
    await h.db.db.insert(exposures).values({ id: exposureId, tenantId: h.b.IMMUNE_TENANT_ID, applicationId: h.b.IMMUNE_APP_ID, vulnerabilityId: CVE, package: "busboy", installedVersion: "0.2.0", status: "open", data: {}, createdAt: h.clock.now, updatedAt: h.clock.now });

    const offers = await h.call(tb, "GET", `/v1/rule-templates?applicationId=${h.b.IMMUNE_APP_ID}`);
    expect(offers.status).toBe(200);
    expect(offers.body.items).toHaveLength(1);
    expect(offers.body.items[0]).toMatchObject({ template: { id: templateId, confidence: 0.6 }, exposureIds: [exposureId], proposal: { suggestedMode: "shadow", scope: { methods: ["POST"] } } });
    const wire = JSON.stringify(offers.body);
    expect(wire).not.toContain(h.a.IMMUNE_TENANT_ID);
    expect(wire).not.toContain("/tenant-a/private-upload");
    expect(wire).not.toContain("validatorHashes");

    expect((await h.call(tb, "GET", `/v1/rule-templates?applicationId=${h.a.IMMUNE_APP_ID}`)).status).toBe(404);
    expect((await h.call(tb, "POST", `/v1/rule-templates/${templateId}/adopt`, { applicationId: h.a.IMMUNE_APP_ID })).status).toBe(404);
    expect((await h.call(tb, "POST", "/v1/rule-templates/tpl_missing/adopt", { applicationId: h.b.IMMUNE_APP_ID })).status).toBe(404);
    expect((await h.call(tb, "GET", "/v1/policies")).body.items.filter((p: { category: string }) => p.category === "global-vulnerability")).toEqual([]);
    expect((await h.call(h.a.IMMUNE_USER_TOKEN, "GET", `/v1/rule-templates?applicationId=${h.a.IMMUNE_APP_ID}`)).body.items).toEqual([]);
  });

  it("adopts as a DRAFT in shadow and gains confidence once the second tenant proves it too", async () => {
    const tb = h.b.IMMUNE_USER_TOKEN;
    const adopted = await h.call(tb, "POST", `/v1/rule-templates/${templateId}/adopt`, { applicationId: h.b.IMMUNE_APP_ID });
    expect(adopted.status).toBe(201);
    expect(adopted.body.policy).toMatchObject({ status: "DRAFT", mode: "shadow", tenantId: h.b.IMMUNE_TENANT_ID, confidence: 0.6 });

    adoptedByB = adopted.body.policy.id;
    const id = await enforceExisting(h.b, adopted.body.policy.id);
    await blockedRequest(h.b, id);
    const promoted = await h.call(tb, "POST", `/v1/policies/${id}/promote-template`);
    expect(promoted.status).toBe(200);
    expect(promoted.body).toMatchObject({ counted: true, template: { id: templateId, evidence: { tenantsValidated: 2, blockedCount: 3, fpCount: 0 }, confidence: 0.8 } });

    expect((await h.call(tb, "POST", `/v1/policies/${id}/feedback`, { outcome: "false_positive" })).status).toBe(201);
    const [row] = await h.db.db.select().from(ruleTemplates).where(eq(ruleTemplates.id, templateId));
    expect(row?.fpCount).toBe(1);
    expect(row?.confidence).toBeLessThan(0.8);
  });

  it("counts one false positive per adopting tenant, however often it reports", async () => {
    const tb = h.b.IMMUNE_USER_TOKEN;
    const before = await template(templateId);
    expect(before?.fpCount).toBe(1);
    for (let i = 0; i < 3; i++) expect((await h.call(tb, "POST", `/v1/policies/${adoptedByB}/feedback`, { outcome: "false_positive" })).status).toBe(201);
    expect((await h.call(tb, "POST", `/v1/policies/${adoptedByB}/rollback`, {})).status).toBe(200);
    const after = await template(templateId);
    expect(after?.fpCount).toBe(1);
    expect(after?.confidence).toBe(before?.confidence);
    expect(after?.fpReporterHashes).toHaveLength(1);
    expect(JSON.stringify(after)).not.toContain(h.b.IMMUNE_TENANT_ID);
    expect(after?.fpReporterHashes.some((x) => after.validatorHashes.includes(x))).toBe(false);
  });

  it("ignores a template reference a tenant writes into its own evidence", async () => {
    const tb = h.b.IMMUNE_USER_TOKEN;
    const before = await template(templateId);
    const forged = await enforcing(h.b, { applicationId: h.b.IMMUNE_APP_ID, proposal: proposal({ scope: { routes: ["/forged/ref"], methods: ["PUT"] }, evidence: [{ kind: "runtime", summary: "Shared template", ref: `rule-template:${templateId}` }] }) });
    const [row] = await h.db.db.select().from(policies).where(eq(policies.id, forged));
    expect(row?.adoptedFromTemplateId).toBeNull();
    expect((await h.call(tb, "POST", `/v1/policies/${forged}/feedback`, { outcome: "false_positive" })).status).toBe(201);
    expect((await h.call(tb, "POST", `/v1/policies/${forged}/rollback`, {})).status).toBe(200);
    expect(await template(templateId)).toEqual(before);

    const [adopted] = await h.db.db.select().from(policies).where(eq(policies.id, adoptedByB));
    expect(adopted?.adoptedFromTemplateId).toBe(templateId);
  });

  it("refuses to promote a derived rule whose logic the tenant changed", async () => {
    const tb = h.b.IMMUNE_USER_TOKEN;
    const id = await derivedDraft(h.b, CVE, ["/tenant-b/upload"]);
    const revised = await h.call(tb, "PATCH", `/v1/policies/${id}`, { proposal: proposal({ category: "global-vulnerability", scope: { routes: ["/tenant-b/upload"], methods: ["POST"] }, conditions: { field: "request.contentType", operator: "starts-with", value: "application/json" } }) });
    expect(revised.status).toBe(200);
    await enforceExisting(h.b, id);
    await blockedRequest(h.b, id);
    const before = await h.db.db.select().from(ruleTemplates);
    const refused = await h.call(tb, "POST", `/v1/policies/${id}/promote-template`);
    expect(refused.status).toBe(422);
    expect(refused.body.error.message).toContain("no longer matches");
    expect(await h.db.db.select().from(ruleTemplates)).toEqual(before);
  });

  it("refuses to promote a rule whose advisory is not in the catalogue, or whose provenance was never recorded", async () => {
    const tb = h.b.IMMUNE_USER_TOKEN;
    const unknown = await enforceExisting(h.b, await derivedDraft(h.b, "CVE-2099-9999", ["/tenant-b/unknown"]));
    await blockedRequest(h.b, unknown);
    const noAdvisory = await h.call(tb, "POST", `/v1/policies/${unknown}/promote-template`);
    expect(noAdvisory.status).toBe(422);
    expect(noAdvisory.body.error.message).toContain("not in the catalogue");

    // A row written before provenance was recorded: `source` alone says global-intelligence, the server-side column is empty.
    const legacy = await enforceExisting(h.b, await derivedDraft(h.b, CVE, ["/tenant-b/legacy"]));
    await h.db.db.update(policies).set({ platformConditionHash: null }).where(eq(policies.id, legacy));
    await blockedRequest(h.b, legacy);
    const unproven = await h.call(tb, "POST", `/v1/policies/${legacy}/promote-template`);
    expect(unproven.status).toBe(422);
    expect(unproven.body.error.message).toContain("not derived by the platform");
  });

  it("keeps a template promoted by an ordinary tenant out of every offer until a platform operator reviews it", async () => {
    const OTHER = "CVE-2099-0002";
    const ta = h.a.IMMUNE_USER_TOKEN;
    const tb = h.b.IMMUNE_USER_TOKEN;
    await h.db.db.insert(vulnerabilities).values({ id: OTHER, aliases: [], packages: ["busboy"], data: {}, createdAt: h.clock.now, updatedAt: h.clock.now });
    const id = await enforceExisting(h.b, await derivedDraft(h.b, OTHER, ["/tenant-b/review"]));
    await blockedRequest(h.b, id);
    const promoted = await h.call(tb, "POST", `/v1/policies/${id}/promote-template`);
    expect(promoted.status).toBe(200);
    expect(promoted.body.counted).toBe(true);
    const pending: string = promoted.body.template.id;
    expect((await template(pending))?.reviewedAt).toBeNull();

    await h.db.db.insert(exposures).values({ id: newId("exp"), tenantId: h.a.IMMUNE_TENANT_ID, applicationId: h.a.IMMUNE_APP_ID, vulnerabilityId: OTHER, package: "busboy", installedVersion: "0.2.0", status: "open", data: {}, createdAt: h.clock.now, updatedAt: h.clock.now });
    const hidden = await h.call(ta, "GET", `/v1/rule-templates?applicationId=${h.a.IMMUNE_APP_ID}`);
    expect(hidden.body.items.map((o: { template: { id: string } }) => o.template.id)).not.toContain(pending);
    expect((await h.call(ta, "POST", `/v1/rule-templates/${pending}/adopt`, { applicationId: h.a.IMMUNE_APP_ID })).status).toBe(404);

    expect((await h.call(tb, "POST", `/v1/rule-templates/${pending}/review`)).status).toBe(403);
    expect((await template(pending))?.reviewedAt).toBeNull();
    expect((await h.call(ta, "POST", "/v1/rule-templates/tpl_missing/review")).status).toBe(404);
    expect((await h.call(ta, "POST", `/v1/rule-templates/${pending}/review`)).status).toBe(200);
    const offered = await h.call(ta, "GET", `/v1/rule-templates?applicationId=${h.a.IMMUNE_APP_ID}`);
    expect(offered.body.items.map((o: { template: { id: string } }) => o.template.id)).toContain(pending);
  });
});
