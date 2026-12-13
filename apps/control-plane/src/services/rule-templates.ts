import { createHash, createHmac } from "node:crypto";
import type { Queryable } from "@immune/db";
import { newId } from "@immune/db";
import { enforcementRecords, exposures, organizations, policies, ruleTemplates, vulnerabilities } from "@immune/db/schema";
import { type Policy, type PolicyProposal, PolicyProposalSchema } from "@immune/policy-schema";
import { canonicalJson } from "@immune/security";
import { ok } from "@immune/shared-types";
import { and, eq, inArray, sql } from "drizzle-orm";
import { type Ctx, fail, notFound, type R } from "../core";
import { type FeedbackOutcome, negativeFeedbackForPolicy, ruleClassOf } from "./rule-feedback";

type TemplateRow = typeof ruleTemplates.$inferSelect;

const BLOCKING_ACTIONS = ["deny", "quarantine", "restrict-session", "require-step-up-auth", "rate-limit"];
const TEMPLATE_REF = "rule-template:";

/** What a template carries: the rule's logic only. Routes, operations, deployments, roles and sessions are tenant data and never leave the tenant. */
export interface TemplateCondition {
  category: Policy["category"];
  action: Policy["action"];
  methods: string[];
  conditions: Policy["conditions"] | null;
  onMissingContext: Policy["onMissingContext"];
}

export interface RuleTemplateView {
  id: string;
  ruleClass: string;
  vulnerabilityId: string;
  condition: TemplateCondition;
  evidence: { tenantsValidated: number; blockedCount: number; fpCount: number };
  confidence: number;
  updatedAt: number;
}

export const templateView = (row: TemplateRow): RuleTemplateView => ({
  id: row.id,
  ruleClass: row.ruleClass,
  vulnerabilityId: row.vulnerabilityId,
  condition: row.condition as unknown as TemplateCondition,
  evidence: { tenantsValidated: row.tenantsValidated, blockedCount: row.blockedCount, fpCount: row.fpCount },
  confidence: row.confidence,
  updatedAt: row.updatedAt,
});

/** 0.6 with one validating tenant, 0.8 with two, 0.9 with three; every false positive reported on an adopted copy pulls it back down. */
export function templateConfidence(tenantsValidated: number, blockedCount: number, fpCount: number): number {
  const network = 1 - 0.8 * 0.5 ** Math.max(1, tenantsValidated);
  const precision = fpCount === 0 ? 1 : blockedCount / (blockedCount + 10 * fpCount);
  return Math.round(network * precision * 1000) / 1000;
}

function conditionOf(policy: Policy): TemplateCondition {
  return { category: policy.category, action: policy.action, methods: [...(policy.scope.methods ?? [])].sort(), conditions: policy.conditions ?? null, onMissingContext: policy.onMissingContext };
}

export const conditionHashOf = (policy: Policy): string => createHash("sha256").update(canonicalJson(conditionOf(policy))).digest("hex");

async function tenantDigest(q: Queryable, tenantId: string, label: string): Promise<string | null> {
  const [org] = await q.select({ key: organizations.pseudonymKey }).from(organizations).where(eq(organizations.id, tenantId)).limit(1);
  return org ? createHmac("sha256", org.key).update(label).digest("hex") : null;
}

const validatorHash = (q: Queryable, tenantId: string, vulnerabilityId: string, conditionHash: string) => tenantDigest(q, tenantId, `${vulnerabilityId}:${conditionHash}`);
// A different label than the validator digest, so the two sets of one template cannot be joined to tell that a validator also reported.
const fpReporterHash = (q: Queryable, tenantId: string, templateId: string) => tenantDigest(q, tenantId, `fp:${templateId}`);

/**
 * Promotes a rule this tenant has proven (enforcing, blocked real requests, no false positive or rollback) into the
 * global catalogue. Only rules derived from a public advisory qualify: their logic comes from the advisory, not from the tenant.
 * `policy.source` is not proof of that on its own: the advisory must be in the catalogue and the rule logic must still be
 * exactly what the platform derived when it created the draft. `reviewedByOperator` is what lets the template be offered.
 */
export async function promoteToTemplate(ctx: Ctx, tx: Queryable, policy: Policy, reviewedByOperator: boolean): Promise<R<{ template: RuleTemplateView; counted: boolean }>> {
  const refuse = (reason: string) => fail(422, "not_promotable", reason);
  if (policy.source.kind !== "global-intelligence" || !policy.source.ref) return refuse("only rules derived from a public advisory can become a shared template");
  const [provenance] = await tx.select({ hash: policies.platformConditionHash }).from(policies).where(and(eq(policies.tenantId, policy.tenantId), eq(policies.id, policy.id))).limit(1);
  if (!provenance?.hash) return refuse("the rule was not derived by the platform from a public advisory");
  const [advisory] = await tx.select({ id: vulnerabilities.id }).from(vulnerabilities).where(eq(vulnerabilities.id, policy.source.ref)).limit(1);
  if (!advisory) return refuse("the advisory this rule refers to is not in the catalogue");
  if (conditionHashOf(policy) !== provenance.hash) return refuse("the rule no longer matches the mitigation the platform derived for this advisory");
  if (policy.status !== "ENFORCING") return refuse(`the rule must be enforcing (it is ${policy.status})`);
  if ((await negativeFeedbackForPolicy(tx, policy.tenantId, policy.id)) > 0) return refuse("the rule has false positives or rollbacks on record");
  const [hits] = await tx
    .select({ n: sql<number>`count(*)::int` })
    .from(enforcementRecords)
    .where(and(eq(enforcementRecords.tenantId, policy.tenantId), eq(enforcementRecords.applicationId, policy.applicationId), eq(enforcementRecords.policyId, policy.id), eq(enforcementRecords.enforced, true), inArray(enforcementRecords.action, BLOCKING_ACTIONS)));
  const blocked = hits?.n ?? 0;
  if (blocked === 0) return refuse("the rule has not blocked any request while enforcing");

  const vulnerabilityId = policy.source.ref;
  const condition = conditionOf(policy);
  const conditionHash = provenance.hash;
  const validator = await validatorHash(tx, policy.tenantId, vulnerabilityId, conditionHash);
  if (!validator) return notFound("policy");
  const now = ctx.now();
  await tx
    .insert(ruleTemplates)
    .values({ id: newId("tpl"), ruleClass: ruleClassOf(policy), vulnerabilityId, conditionHash, condition: condition as unknown as Record<string, unknown>, confidence: templateConfidence(0, 0, 0), createdAt: now, updatedAt: now })
    .onConflictDoNothing();
  const [row] = await tx.select().from(ruleTemplates).where(and(eq(ruleTemplates.vulnerabilityId, vulnerabilityId), eq(ruleTemplates.conditionHash, conditionHash))).for("update");
  if (!row) throw new Error("rule template upsert returned no row");
  const reviewedAt = row.reviewedAt ?? (reviewedByOperator ? now : null);
  if (row.validatorHashes.includes(validator)) {
    if (reviewedAt === row.reviewedAt) return ok({ template: templateView(row), counted: false });
    const [reviewed] = await tx.update(ruleTemplates).set({ reviewedAt, updatedAt: now }).where(eq(ruleTemplates.id, row.id)).returning();
    if (!reviewed) throw new Error("rule template update returned no row");
    return ok({ template: templateView(reviewed), counted: false });
  }
  const tenantsValidated = row.tenantsValidated + 1;
  const blockedCount = row.blockedCount + blocked;
  const [updated] = await tx
    .update(ruleTemplates)
    .set({ tenantsValidated, blockedCount, validatorHashes: [...row.validatorHashes, validator], reviewedAt, confidence: templateConfidence(tenantsValidated, blockedCount, row.fpCount), updatedAt: now })
    .where(eq(ruleTemplates.id, row.id))
    .returning();
  if (!updated) throw new Error("rule template update returned no row");
  return ok({ template: templateView(updated), counted: true });
}

function proposalFrom(row: TemplateRow): R<PolicyProposal> {
  const c = row.condition as unknown as TemplateCondition;
  const parsed = PolicyProposalSchema.safeParse({
    category: c.category,
    title: `Shared mitigation for ${row.vulnerabilityId}`,
    explanation: `Mitigation for ${row.vulnerabilityId} validated in enforcement by ${row.tenantsValidated} organisation(s). It carries no routes: review the scope before enforcing.`,
    scope: c.methods.length > 0 ? { methods: c.methods } : {},
    ...(c.conditions ? { conditions: c.conditions } : {}),
    onMissingContext: c.onMissingContext,
    action: c.action,
    // Display only. Which template a policy came from is `policies.adopted_from_template_id`, written by the adopt endpoint.
    evidence: [{ kind: "runtime", summary: `Shared template: ${row.tenantsValidated} organisation(s) validated, ${row.blockedCount} request(s) blocked, ${row.fpCount} false positive(s) reported.`, ref: `${TEMPLATE_REF}${row.id}` }],
    confidence: row.confidence,
    suggestedMode: "shadow",
    limitations: ["Proposed from a shared template; it was never evaluated against this application's traffic."],
  });
  return parsed.success ? ok(parsed.data) : fail(422, "template_invalid", "the stored template no longer forms a valid proposal", parsed.error.issues);
}

export interface TemplateOffer {
  template: RuleTemplateView;
  exposureIds: string[];
  proposal: PolicyProposal;
}

/** Templates that answer an open exposure of this application. Read-only: nothing is drafted or applied here. */
export async function offerTemplates(ctx: Ctx, tenantId: string, applicationId: string): Promise<TemplateOffer[]> {
  const open = await ctx.db.select({ id: exposures.id, vulnerabilityId: exposures.vulnerabilityId }).from(exposures).where(and(eq(exposures.tenantId, tenantId), eq(exposures.applicationId, applicationId), eq(exposures.status, "open"))).limit(2000);
  if (open.length === 0) return [];
  const rows = await ctx.db.select().from(ruleTemplates).where(inArray(ruleTemplates.vulnerabilityId, [...new Set(open.map((e) => e.vulnerabilityId))])).limit(500);
  const offers: TemplateOffer[] = [];
  for (const row of rows) {
    if (row.tenantsValidated === 0 || row.reviewedAt === null) continue;
    const mine = await validatorHash(ctx.db, tenantId, row.vulnerabilityId, row.conditionHash);
    if (mine && row.validatorHashes.includes(mine)) continue;
    const proposal = proposalFrom(row);
    if (!proposal.ok) continue;
    offers.push({ template: templateView(row), exposureIds: open.filter((e) => e.vulnerabilityId === row.vulnerabilityId).map((e) => e.id), proposal: proposal.value });
  }
  return offers.sort((a, b) => b.template.confidence - a.template.confidence);
}

/** The proposal a tenant gets when it takes a template; the caller turns it into a DRAFT through the normal lifecycle. */
export async function templateProposal(ctx: Ctx, tenantId: string, applicationId: string, templateId: string): Promise<R<{ template: RuleTemplateView; proposal: PolicyProposal }>> {
  const [row] = await ctx.db.select().from(ruleTemplates).where(eq(ruleTemplates.id, templateId)).limit(1);
  if (!row || row.tenantsValidated === 0 || row.reviewedAt === null) return notFound("rule template");
  const [exposure] = await ctx.db.select({ id: exposures.id }).from(exposures).where(and(eq(exposures.tenantId, tenantId), eq(exposures.applicationId, applicationId), eq(exposures.vulnerabilityId, row.vulnerabilityId))).limit(1);
  if (!exposure) return fail(409, "template_not_applicable", "this application has no exposure the template answers");
  const proposal = proposalFrom(row);
  return proposal.ok ? ok({ template: templateView(row), proposal: proposal.value }) : proposal;
}

/** A platform operator's review is what makes a promoted template visible to other tenants. */
export async function reviewTemplate(ctx: Ctx, q: Queryable, templateId: string): Promise<R<RuleTemplateView>> {
  const [row] = await q.select().from(ruleTemplates).where(eq(ruleTemplates.id, templateId)).for("update");
  if (!row) return notFound("rule template");
  if (row.reviewedAt !== null) return ok(templateView(row));
  const now = ctx.now();
  const [updated] = await q.update(ruleTemplates).set({ reviewedAt: now, updatedAt: now }).where(eq(ruleTemplates.id, row.id)).returning();
  if (!updated) throw new Error("rule template update returned no row");
  return ok(templateView(updated));
}

/**
 * A false positive or rollback on an adopted copy counts against the shared template, without recording who reported it.
 * The template is the one the adopt endpoint recorded for this policy, and each adopting tenant moves the counter at most once.
 */
export async function templateFeedback(ctx: Ctx, q: Queryable, policy: Policy, outcome: FeedbackOutcome): Promise<void> {
  if (outcome === "true_positive") return;
  const [adopted] = await q.select({ templateId: policies.adoptedFromTemplateId }).from(policies).where(and(eq(policies.tenantId, policy.tenantId), eq(policies.id, policy.id))).limit(1);
  if (!adopted?.templateId) return;
  const [row] = await q.select().from(ruleTemplates).where(eq(ruleTemplates.id, adopted.templateId)).for("update");
  if (!row) return;
  const reporter = await fpReporterHash(q, policy.tenantId, row.id);
  if (!reporter || row.fpReporterHashes.includes(reporter)) return;
  const fpCount = row.fpCount + 1;
  await q.update(ruleTemplates).set({ fpCount, fpReporterHashes: [...row.fpReporterHashes, reporter], confidence: templateConfidence(row.tenantsValidated, row.blockedCount, fpCount), updatedAt: ctx.now() }).where(eq(ruleTemplates.id, row.id));
}
