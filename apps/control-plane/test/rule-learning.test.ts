import { newId } from "@immune/db";
import { enforcementRecords, exposures, ruleFeedback, ruleTemplates } from "@immune/db/schema";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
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
  const advisoryRule = (seed: Seed) => ({
    applicationId: seed.IMMUNE_APP_ID,
    source: { kind: "global-intelligence", generatedBy: "deterministic", ref: CVE },
    proposal: proposal({ category: "global-vulnerability", title: "Block oversized multipart upload", scope: { routes: ["/tenant-a/private-upload"], methods: ["POST"] }, conditions: { field: "request.contentType", operator: "starts-with", value: "multipart/form-data" } }),
  });
  let templateId = "";

  it("promotes only a rule that enforced, blocked a real request and has no false positive", async () => {
    const t = h.a.IMMUNE_USER_TOKEN;
    const id = await enforcing(h.a, advisoryRule(h.a));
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
});
