import { createHash } from "node:crypto";
import type { Queryable } from "@immune/db";
import { newId } from "@immune/db";
import { approvals, baselineRevisions, baselines, behavioralEvents, policies, policyProposals, policyVersions } from "@immune/db/schema";
import { findConflicts, type StaticValidation, validatePolicyStatic } from "@immune/policy-engine";
import { type BacktestReport, BehaviorProfileSchema, DISRUPTIVE_ACTIONS, type Policy, type PolicyProposal, PolicySchema, type PolicyStatus, POLICY_TRANSITIONS, type ValidationIssue } from "@immune/policy-schema";
import { canonicalJson } from "@immune/security";
import { type AuthorityAction, type BehavioralEvent, BehavioralEventSchema, ok } from "@immune/shared-types";
import { and, desc, eq, gt } from "drizzle-orm";
import * as engines from "../adapters/engines";
import { type Actor, audit, type Ctx, fail, illegalTransition, notFound, type R } from "../core";
import { authorize } from "./authority";
import { activePolicies, cutBundle, toBundled } from "./bundles";
import { type FeedbackInput, type FeedbackOutcome, type LearnedConfidence, learnedConfidence, recordFeedback } from "./rule-feedback";
import { conditionHashOf, templateFeedback } from "./rule-templates";

export type ApprovalRow = typeof approvals.$inferSelect;
export const policyOf = (row: { data: unknown }): Policy => row.data as Policy;

export async function loadPolicy(q: Queryable, tenantId: string, id: string, lock = false): Promise<Policy | null> {
  const base = q.select({ data: policies.data }).from(policies).where(and(eq(policies.id, id), eq(policies.tenantId, tenantId)));
  const [row] = lock ? await base.for("update") : await base.limit(1);
  return row ? policyOf(row) : null;
}

async function persist(ctx: Ctx, tx: Queryable, policy: Policy, actor: Actor, supersedes?: string | null, provenance?: PlatformProvenance): Promise<void> {
  const now = ctx.now();
  // The provenance columns are written by this insert only; the update branch must never touch them.
  await tx
    .insert(policies)
    .values({ id: policy.id, tenantId: policy.tenantId, applicationId: policy.applicationId, status: policy.status, category: policy.category, revision: policy.revision, supersedes: supersedes ?? null, data: policy, platformConditionHash: provenance ? conditionHashOf(policy) : null, adoptedFromTemplateId: provenance?.adoptedFromTemplateId ?? null, createdAt: policy.createdAt, updatedAt: now })
    .onConflictDoUpdate({ target: policies.id, set: { status: policy.status, revision: policy.revision, data: policy, updatedAt: now } });
  await tx.insert(policyVersions).values({ tenantId: policy.tenantId, policyId: policy.id, revision: policy.revision, status: policy.status, actor: `${actor.type}:${actor.id}`, at: now, data: policy });
  ctx.events.publish({ type: "policy.updated", tenantId: policy.tenantId, applicationId: policy.applicationId, data: { policyId: policy.id, status: policy.status, revision: policy.revision, category: policy.category, title: policy.title } });
}

/** Binds an approval to exactly what would be enforced: any edit to the enforcement-relevant content changes the hash. */
export function actionHash(policy: Policy): string {
  const { mode: _mode, ...bundled } = toBundled(policy);
  return createHash("sha256").update(canonicalJson({ policyId: policy.id, revision: policy.revision, bundled })).digest("hex");
}

/** Present only when the platform itself derived the rule logic (advisory mitigation or shared template). Never built from request input. */
export interface PlatformProvenance {
  adoptedFromTemplateId?: string;
}

export interface DraftInput {
  tenantId: string;
  applicationId: string;
  proposal: PolicyProposal;
  source: Policy["source"];
  supersedes?: string;
  incidentId?: string;
  origin: string;
  actor: Actor;
  requestId?: string | null;
  provenance?: PlatformProvenance;
}

/** The only way a policy comes into existence. Everything — LLM output included — starts as a DRAFT. */
export async function createDraft(ctx: Ctx, tx: Queryable, input: DraftInput): Promise<R<Policy>> {
  const now = ctx.now();
  const p = input.proposal;
  const learning = await learnedConfidence(tx, input.tenantId, p);
  const parsed = PolicySchema.safeParse({
    id: newId("pol"),
    revision: 1,
    category: p.category,
    title: p.title,
    scope: p.scope,
    conditions: p.conditions,
    onMissingContext: p.onMissingContext,
    action: p.action,
    mode: learning.disposition === "recommend-only" ? "shadow" : p.suggestedMode,
    priority: p.priority,
    expiresAt: p.expiresAt,
    incidentId: input.incidentId,
    tenantId: input.tenantId,
    applicationId: input.applicationId,
    explanation: p.explanation,
    source: input.source,
    evidence: p.evidence,
    confidence: p.confidence,
    status: "DRAFT",
    requiresApproval: DISRUPTIVE_ACTIONS.has(p.action.type) || p.action.type === "allow",
    createdAt: now,
    expiration: p.expiresAt ? "at-expiry" : "none",
  });
  if (!parsed.success) return fail(400, "validation_failed", "proposal does not form a valid policy", parsed.error.issues);
  const policy = parsed.data;
  if ((policy.source.kind === "global-intelligence") !== (input.provenance !== undefined)) throw new Error("global-intelligence drafts and platform provenance must come together");
  await tx.insert(policyProposals).values({ id: newId("prp"), tenantId: input.tenantId, applicationId: input.applicationId, origin: input.origin, proposal: p, policyId: policy.id, createdBy: `${input.actor.type}:${input.actor.id}`, createdAt: now });
  await persist(ctx, tx, policy, input.actor, input.supersedes, input.provenance);
  await audit(ctx, tx, { tenantId: input.tenantId, actor: input.actor, action: "policy.create", resourceType: "policy", resourceId: policy.id, applicationId: input.applicationId, requestId: input.requestId, detail: { category: policy.category, action: policy.action.type, origin: input.origin, generatedBy: input.source.generatedBy, learnedConfidence: learning.learnedConfidence, disposition: learning.disposition } });
  return ok(policy);
}

export async function reviseDraft(ctx: Ctx, tx: Queryable, policy: Policy, proposal: PolicyProposal, actor: Actor): Promise<R<Policy>> {
  if (!["DRAFT", "VALIDATION_FAILED", "REJECTED"].includes(policy.status)) return illegalTransition(policy.status, "DRAFT", POLICY_TRANSITIONS[policy.status]);
  const parsed = PolicySchema.safeParse({
    ...policy,
    revision: policy.revision + 1,
    category: proposal.category,
    title: proposal.title,
    scope: proposal.scope,
    conditions: proposal.conditions,
    onMissingContext: proposal.onMissingContext,
    action: proposal.action,
    mode: proposal.suggestedMode,
    priority: proposal.priority,
    expiresAt: proposal.expiresAt,
    explanation: proposal.explanation,
    evidence: proposal.evidence,
    confidence: proposal.confidence,
    status: "DRAFT",
    requiresApproval: DISRUPTIVE_ACTIONS.has(proposal.action.type) || proposal.action.type === "allow",
    authorizationRef: undefined,
    validation: {},
  });
  if (!parsed.success) return fail(400, "validation_failed", "proposal does not form a valid policy", parsed.error.issues);
  await persist(ctx, tx, parsed.data, actor);
  await audit(ctx, tx, { tenantId: policy.tenantId, actor, action: "policy.revise", resourceType: "policy", resourceId: policy.id, applicationId: policy.applicationId, detail: { revision: parsed.data.revision } });
  return ok(parsed.data);
}

export async function transition(ctx: Ctx, tx: Queryable, policy: Policy, to: PolicyStatus, actor: Actor, patch: Partial<Policy> = {}, requestId?: string | null): Promise<R<Policy>> {
  const allowed = POLICY_TRANSITIONS[policy.status];
  if (!allowed.includes(to)) return illegalTransition(policy.status, to, allowed);
  const next: Policy = { ...policy, ...patch, status: to };
  await persist(ctx, tx, next, actor);
  await audit(ctx, tx, { tenantId: policy.tenantId, actor, action: `policy.${to.toLowerCase()}`, resourceType: "policy", resourceId: policy.id, applicationId: policy.applicationId, requestId, detail: { from: policy.status, to, revision: policy.revision } });
  return ok(next);
}

export async function recentEvents(q: Queryable, tenantId: string, applicationId: string, since: number, limit = 20_000): Promise<BehavioralEvent[]> {
  const rows = await q
    .select({ event: behavioralEvents.event })
    .from(behavioralEvents)
    .where(and(eq(behavioralEvents.tenantId, tenantId), eq(behavioralEvents.applicationId, applicationId), gt(behavioralEvents.ts, since)))
    .orderBy(desc(behavioralEvents.ts))
    .limit(limit);
  const out: BehavioralEvent[] = [];
  for (const r of rows) {
    const e = BehavioralEventSchema.safeParse(r.event);
    if (e.success) out.push(e.data);
  }
  return out.reverse();
}

export async function approvedProfile(q: Queryable, tenantId: string, applicationId: string) {
  const [pointer] = await q.select().from(baselines).where(and(eq(baselines.applicationId, applicationId), eq(baselines.tenantId, tenantId))).limit(1);
  if (!pointer?.approvedRevisionId) return null;
  const [rev] = await q.select({ profile: baselineRevisions.profile }).from(baselineRevisions).where(eq(baselineRevisions.id, pointer.approvedRevisionId)).limit(1);
  const parsed = rev ? BehaviorProfileSchema.safeParse(rev.profile) : null;
  return parsed?.success ? parsed.data : null;
}

export async function runBacktest(ctx: Ctx, q: Queryable, policy: Policy, windowDays: number): Promise<{ available: boolean; backtest: BacktestReport | null; limitations: string[] }> {
  const profile = await approvedProfile(q, policy.tenantId, policy.applicationId);
  if (!profile) return { available: false, backtest: null, limitations: ["No approved behavioral baseline for this application; backtest skipped."] };
  const events = await recentEvents(q, policy.tenantId, policy.applicationId, ctx.now() - windowDays * 86_400_000);
  if (events.length === 0) return { available: false, backtest: null, limitations: ["No stored behavioral events in the requested window; backtest skipped."] };
  const result = await engines.backtest(toBundled(policy), events, profile);
  if (!result.ok) return { available: false, backtest: null, limitations: [`Backtest engine ${result.error.code === "engine-unavailable" ? "is not available" : "failed"} (${result.error.engine}).`] };
  return { available: true, backtest: result.value, limitations: result.value.limitations };
}

export interface ValidationOutcome {
  policy: Policy;
  static: StaticValidation;
  conflicts: ValidationIssue[];
  backtest: BacktestReport | null;
}

export async function validatePolicy(ctx: Ctx, tx: Queryable, policy: Policy, actor: Actor): Promise<R<ValidationOutcome>> {
  let current = policy;
  if (current.status === "VALIDATION_FAILED") {
    const back = await transition(ctx, tx, current, "DRAFT", actor);
    if (!back.ok) return back;
    current = back.value;
  }
  const started = await transition(ctx, tx, current, "VALIDATING", actor);
  if (!started.ok) return started;
  const now = ctx.now();
  const bundled = toBundled(started.value);
  const staticResult = validatePolicyStatic(bundled);
  const others = (await activePolicies(tx, policy.tenantId, policy.applicationId)).filter((p) => p.id !== policy.id).map((p) => toBundled(p));
  const conflicts = staticResult.ok ? findConflicts(bundled, others) : [];
  const passed = staticResult.ok && !conflicts.some((c) => c.severity === "error");
  const bt = passed ? await runBacktest(ctx, tx, started.value, 30) : { backtest: null };
  const validation: Policy["validation"] = {
    ...started.value.validation,
    static: { ok: passed, issues: [...staticResult.issues, ...conflicts], at: now },
    ...(bt.backtest ? { backtest: { ...bt.backtest, at: now } } : {}),
  };
  const done = await transition(ctx, tx, started.value, passed ? "VALIDATED" : "VALIDATION_FAILED", actor, { validation });
  if (!done.ok) return done;
  return ok({ policy: done.value, static: staticResult, conflicts, backtest: bt.backtest });
}

export function authorityActionFor(policy: Policy): AuthorityAction {
  if (policy.category === "global-vulnerability" && !DISRUPTIVE_ACTIONS.has(policy.action.type)) return "apply-verified-global-rules";
  switch (policy.action.type) {
    case "deny":
    case "quarantine":
      return "block-endpoints";
    case "rate-limit":
      return "rate-limit-sessions";
    case "require-step-up-auth":
      return "request-additional-authentication";
    case "restrict-session":
    case "allow":
      return "restrict-sensitive-operations";
    case "collect-telemetry":
      return "collect-additional-telemetry";
    default:
      return "increase-monitoring";
  }
}

export interface ApprovalInput {
  tenantId: string;
  applicationId: string;
  kind: "policy-activation" | "quarantine" | "restoration" | "external-deployment";
  action: AuthorityAction;
  resourceType: "policy" | "quarantine";
  resourceId: string;
  policy: Policy;
  hash: string;
  summary: string;
  requestedBy: Actor;
  status?: "pending" | "approved";
}

export async function createApproval(ctx: Ctx, tx: Queryable, input: ApprovalInput): Promise<ApprovalRow> {
  const now = ctx.now();
  const auto = input.status === "approved";
  const [row] = await tx
    .insert(approvals)
    .values({
      id: newId("apr"),
      tenantId: input.tenantId,
      applicationId: input.applicationId,
      kind: input.kind,
      action: input.action,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      policyId: input.policy.id,
      policyRevision: input.policy.revision,
      actionHash: input.hash,
      summary: input.summary,
      status: input.status ?? "pending",
      requestedBy: `${input.requestedBy.type}:${input.requestedBy.id}`,
      decidedBy: auto ? "authority:automatic" : null,
      decidedAt: auto ? now : null,
      expiresAt: now + ctx.config.approvalTtlMs,
      createdAt: now,
    })
    .returning();
  if (!row) throw new Error("approval insert returned no row");
  if (!auto) ctx.events.publish({ type: "approval.created", tenantId: input.tenantId, applicationId: input.applicationId, data: { approval: row } });
  return row;
}

export async function submitPolicy(ctx: Ctx, tx: Queryable, policy: Policy, actor: Actor, requestId?: string | null): Promise<R<{ policy: Policy; approval: ApprovalRow | null; learning: LearnedConfidence }>> {
  if (policy.status !== "VALIDATED") return illegalTransition(policy.status, "PENDING_APPROVAL", POLICY_TRANSITIONS[policy.status]);
  const action = authorityActionFor(policy);
  const learning = await learnedConfidence(tx, policy.tenantId, policy);
  const scopeEndpoints = (policy.scope.routes?.length ?? 0) + (policy.scope.operations?.length ?? 0);
  const auth = await authorize(ctx, tx, {
    tenantId: policy.tenantId,
    applicationId: policy.applicationId,
    action,
    actor,
    requestId,
    context: { confidence: learning.learnedConfidence, endpoints: scopeEndpoints, sessions: policy.scope.sessionIds?.length ?? 0, durationSeconds: policy.expiresAt ? Math.max(0, Math.round((policy.expiresAt - ctx.now()) / 1000)) : undefined },
  });
  if (auth.decision === "forbidden") return fail(403, "authority_forbidden", `authority for ${action} is "never"`, { action, reason: auth.reason });
  const hash = actionHash(policy);
  const summary = `${policy.mode === "enforce" ? "Enforce" : "Shadow"} "${policy.title}" (${policy.action.type})`;
  // Customer exceptions loosen protection, so a standing automatic grant never covers them.
  // A rule class this tenant keeps reverting stays a recommendation: a standing grant never activates it on its own.
  const automatic = auth.decision === "allowed" && policy.action.type !== "allow" && learning.disposition === "eligible";
  if (automatic) {
    const approval = await createApproval(ctx, tx, { tenantId: policy.tenantId, applicationId: policy.applicationId, kind: "policy-activation", action, resourceType: "policy", resourceId: policy.id, policy, hash, summary, requestedBy: actor, status: "approved" });
    const approved = await transition(ctx, tx, policy, "APPROVED", actor, { authorizationRef: `approval:${approval.id}` }, requestId);
    return approved.ok ? ok({ policy: approved.value, approval: null, learning }) : approved;
  }
  const pending = await transition(ctx, tx, policy, "PENDING_APPROVAL", actor, {}, requestId);
  if (!pending.ok) return pending;
  const approval = await createApproval(ctx, tx, { tenantId: policy.tenantId, applicationId: policy.applicationId, kind: "policy-activation", action, resourceType: "policy", resourceId: policy.id, policy: pending.value, hash, summary, requestedBy: actor });
  return ok({ policy: pending.value, approval, learning });
}

/** The decided approval for exactly this policy id + revision + content, if one exists. */
async function boundApproval(tx: Queryable, policy: Policy): Promise<{ decidedBy: string | null } | null> {
  const rows = await tx
    .select({ decidedBy: approvals.decidedBy })
    .from(approvals)
    .where(and(eq(approvals.tenantId, policy.tenantId), eq(approvals.policyId, policy.id), eq(approvals.policyRevision, policy.revision), eq(approvals.actionHash, actionHash(policy)), eq(approvals.status, "approved")))
    .limit(1);
  return rows[0] ?? null;
}

export async function activatePolicy(ctx: Ctx, tx: Queryable, policy: Policy, to: "SHADOW" | "ENFORCING", actor: Actor, requestId?: string | null): Promise<R<{ policy: Policy; bundleRevision: number }>> {
  if (!POLICY_TRANSITIONS[policy.status].includes(to)) return illegalTransition(policy.status, to, POLICY_TRANSITIONS[policy.status]);
  const approval = await boundApproval(tx, policy);
  if (!approval) {
    await audit(ctx, tx, { tenantId: policy.tenantId, actor, action: `policy.${to.toLowerCase()}`, resourceType: "policy", resourceId: policy.id, applicationId: policy.applicationId, requestId, outcome: "denied", detail: { reason: "no approval bound to this revision and content" } });
    return fail(403, "authority_forbidden", "no approval is bound to this policy revision and content", { action: authorityActionFor(policy), reason: "approval-missing" });
  }
  if (to === "ENFORCING" && approval.decidedBy === "authority:automatic" && (await learnedConfidence(tx, policy.tenantId, policy)).disposition === "recommend-only") {
    await audit(ctx, tx, { tenantId: policy.tenantId, actor, action: "policy.enforcing", resourceType: "policy", resourceId: policy.id, applicationId: policy.applicationId, requestId, outcome: "denied", detail: { reason: "learned confidence fell below the enforcement line after the automatic approval" } });
    return fail(409, "learned_confidence_too_low", "this kind of rule has been reverted too often to enforce on an automatic approval; a human approval is required", { action: authorityActionFor(policy), reason: "recommend-only" });
  }
  const next = await transition(ctx, tx, policy, to, actor, { mode: to === "ENFORCING" ? "enforce" : "shadow", effectiveAt: ctx.now() }, requestId);
  if (!next.ok) return next;
  const [row] = await tx.select({ supersedes: policies.supersedes }).from(policies).where(eq(policies.id, policy.id)).limit(1);
  if (row?.supersedes) {
    const old = await loadPolicy(tx, policy.tenantId, row.supersedes, true);
    // The link is checked at creation; a row written before that check must still never reach into another application.
    if (old && old.applicationId === policy.applicationId && POLICY_TRANSITIONS[old.status].includes("SUPERSEDED")) await transition(ctx, tx, old, "SUPERSEDED", actor, {}, requestId);
  }
  const bundleRevision = await cutBundle(ctx, tx, policy.tenantId, policy.applicationId, `policy ${policy.id} ${to.toLowerCase()}`);
  return ok({ policy: next.value, bundleRevision });
}

export async function learnFrom(ctx: Ctx, tx: Queryable, policy: Policy, outcome: FeedbackOutcome, source: FeedbackInput["source"], actor: Actor): Promise<{ id: string; ruleClass: string }> {
  const recorded = await recordFeedback(ctx, tx, { policy, outcome, source, actor });
  await templateFeedback(ctx, tx, policy, outcome);
  await audit(ctx, tx, { tenantId: policy.tenantId, actor, action: "policy.feedback", resourceType: "policy", resourceId: policy.id, applicationId: policy.applicationId, detail: { outcome, source, ruleClass: recorded.ruleClass } });
  return recorded;
}

/** `operatorRevert` marks a person undoing an active rule; lifecycle revokes (quarantine restored, route gone from the code) teach nothing. */
export async function revokePolicy(ctx: Ctx, tx: Queryable, policy: Policy, actor: Actor, reason: string | undefined, requestId?: string | null, operatorRevert = false): Promise<R<{ policy: Policy; bundleRevision: number | null }>> {
  const wasActive = policy.status === "SHADOW" || policy.status === "ENFORCING";
  const next = await transition(ctx, tx, policy, "REVOKED", actor, {}, requestId);
  if (!next.ok) return next;
  if (operatorRevert && policy.status === "ENFORCING") await learnFrom(ctx, tx, policy, "rollback", "policy-revoke", actor);
  await tx.update(approvals).set({ status: "expired" }).where(and(eq(approvals.tenantId, policy.tenantId), eq(approvals.policyId, policy.id), eq(approvals.status, "pending")));
  const bundleRevision = wasActive ? await cutBundle(ctx, tx, policy.tenantId, policy.applicationId, `policy ${policy.id} revoked${reason ? `: ${reason.slice(0, 120)}` : ""}`) : null;
  return ok({ policy: next.value, bundleRevision });
}

export async function rollbackPolicy(ctx: Ctx, tx: Queryable, policy: Policy, actor: Actor, reason: string | undefined, requestId?: string | null): Promise<R<{ policy: Policy; bundleRevision: number | null }>> {
  if (policy.status === "ENFORCING") {
    const next = await transition(ctx, tx, policy, "SHADOW", actor, { mode: "shadow" }, requestId);
    if (!next.ok) return next;
    await learnFrom(ctx, tx, policy, "rollback", "policy-rollback", actor);
    return ok({ policy: next.value, bundleRevision: await cutBundle(ctx, tx, policy.tenantId, policy.applicationId, `policy ${policy.id} rolled back to shadow`) });
  }
  if (policy.status === "SHADOW") return revokePolicy(ctx, tx, policy, actor, reason, requestId);
  return illegalTransition(policy.status, "SHADOW", POLICY_TRANSITIONS[policy.status]);
}
