import type { Queryable } from "@immune/db";
import { newId } from "@immune/db";
import { agents, approvals, deploymentReceipts, externalDeployments, quarantines } from "@immune/db/schema";
import type { Policy, PolicyProposal, PolicyScope } from "@immune/policy-schema";
import { ok, type Quarantine, QUARANTINE_TRANSITIONS, type QuarantineState, type RestorationChecklist, type Severity } from "@immune/shared-types";
import { and, eq, gt, gte, inArray } from "drizzle-orm";
import { type Actor, audit, type Ctx, fail, illegalTransition, notFound, type R } from "../core";
import { authorize } from "./authority";
import { type Distribution, distributionOf } from "./bundles";
import { decideExternalApproval, type ExternalState, externalHash, externalOf } from "./external-enforcement";
import { reflectContainment, timeline } from "./incidents";
import { actionHash, activatePolicy, type ApprovalRow, createApproval, createDraft, loadPolicy, revokePolicy, transition, validatePolicy } from "./policies";

export const quarantineOf = (row: { data: unknown }): Quarantine => row.data as Quarantine;
/** `edge-only`: no live agent confirmed the quarantine; a rule confirmed at the customer's firewall is what blocks the scope. */
export type Containment = "none" | "unconfirmed" | "agents" | "edge-only" | "agents-and-edge";
export type QuarantineView = Quarantine & { reviewOverdue: boolean; distribution: Distribution | null; bundleRevision: number | null; external: ExternalState[]; containment: Containment };
const CONTAINING: readonly QuarantineState[] = ["QUARANTINING", "PARTIALLY_QUARANTINED", "QUARANTINED", "REMEDIATION_IN_PROGRESS", "VERIFYING", "READY_FOR_RESTORATION"];

export const CHECKLIST_ITEMS = ["fixImplemented", "securityTestsPass", "regressionTestsPass", "fixedVersionDeployed", "vulnerableInstancesDrained", "restorationAuthorized"] as const;
export const missingItems = (c: RestorationChecklist): string[] => CHECKLIST_ITEMS.filter((k) => !c[k]);

export async function loadQuarantine(q: Queryable, tenantId: string, id: string, lock = false): Promise<{ quarantine: Quarantine; bundleRevision: number | null } | null> {
  const base = q.select().from(quarantines).where(and(eq(quarantines.id, id), eq(quarantines.tenantId, tenantId)));
  const [row] = lock ? await base.for("update") : await base.limit(1);
  return row ? { quarantine: quarantineOf(row), bundleRevision: row.bundleRevision } : null;
}

export async function viewOf(ctx: Ctx, q: Queryable, quarantine: Quarantine, bundleRevision: number | null): Promise<QuarantineView> {
  const distribution = bundleRevision === null ? null : (await distributionOf(ctx, q, quarantine.tenantId, quarantine.applicationId, bundleRevision)).summary;
  // A passed review deadline is a prompt for a human. It is deliberately not an input to any state change.
  const reviewOverdue = quarantine.state !== "RESTORED" && ctx.now() > quarantine.reviewAt;
  const external = await externalOf(q, quarantine.tenantId, quarantine.policyId);
  const edge = external.some((e) => e.status === "active");
  const byAgents = distribution !== null && distribution.liveAgents > 0 && distribution.active > 0;
  const containment: Containment = !CONTAINING.includes(quarantine.state) ? "none" : byAgents ? (edge ? "agents-and-edge" : "agents") : edge ? "edge-only" : "unconfirmed";
  return { ...quarantine, reviewOverdue, distribution, bundleRevision, external, containment };
}

async function save(ctx: Ctx, tx: Queryable, quarantine: Quarantine, bundleRevision?: number | null): Promise<Quarantine> {
  const next = { ...quarantine, updatedAt: ctx.now() };
  await tx
    .insert(quarantines)
    .values({ id: next.id, tenantId: next.tenantId, applicationId: next.applicationId, incidentId: next.incidentId, state: next.state, policyId: next.policyId, bundleRevision: bundleRevision ?? null, data: next, createdAt: next.createdAt, updatedAt: next.updatedAt })
    .onConflictDoUpdate({ target: quarantines.id, set: { state: next.state, data: next, updatedAt: next.updatedAt, ...(bundleRevision !== undefined ? { bundleRevision } : {}) } });
  ctx.events.publish({ type: "quarantine.updated", tenantId: next.tenantId, applicationId: next.applicationId, data: { quarantine: next } });
  return next;
}

/** Walks only along QUARANTINE_TRANSITIONS; returns the state actually reached. */
async function walk(ctx: Ctx, tx: Queryable, quarantine: Quarantine, path: QuarantineState[], actor: Actor, bundleRevision?: number | null): Promise<R<Quarantine>> {
  let current = quarantine;
  for (const to of path) {
    if (current.state === to) continue;
    const allowed = QUARANTINE_TRANSITIONS[current.state];
    if (!allowed.includes(to)) return illegalTransition(current.state, to, allowed);
    const from = current.state;
    current = await save(ctx, tx, { ...current, state: to, restoredAt: to === "RESTORED" ? ctx.now() : current.restoredAt }, bundleRevision);
    await audit(ctx, tx, { tenantId: current.tenantId, actor, action: "quarantine.transition", resourceType: "quarantine", resourceId: current.id, applicationId: current.applicationId, detail: { from, to } });
  }
  return ok(current);
}

export interface QuarantineRequest {
  tenantId: string;
  applicationId: string;
  incidentId: string;
  scope: PolicyScope;
  reason: string;
  operationalImpact?: string;
  reviewInHours: number;
  owner?: string | null;
  severity?: Severity;
  confidence?: number;
  actor: Actor;
  requestId?: string | null;
}

export type QuarantineOutcome =
  | { status: "quarantining"; quarantine: Quarantine; policy: Policy; approval: null; bundleRevision: number }
  | { status: "pending-approval"; quarantine: Quarantine; policy: Policy; approval: ApprovalRow; bundleRevision: null };

export async function requestQuarantine(ctx: Ctx, tx: Queryable, req: QuarantineRequest): Promise<R<QuarantineOutcome>> {
  const endpoints = (req.scope.routes?.length ?? 0) + (req.scope.operations?.length ?? 0);
  if (endpoints === 0) return fail(400, "validation_failed", "quarantine scope needs at least one route or operation; whole-application quarantine is not supported");
  const auth = await authorize(ctx, tx, {
    tenantId: req.tenantId,
    applicationId: req.applicationId,
    action: "block-endpoints",
    actor: req.actor,
    requestId: req.requestId,
    context: { endpoints, sessions: req.scope.sessionIds?.length ?? 0, severity: req.severity, confidence: req.confidence, durationSeconds: req.reviewInHours * 3600 },
  });
  if (auth.decision === "forbidden") return fail(403, "authority_forbidden", 'authority for block-endpoints is "never"', { action: "block-endpoints", reason: auth.reason });

  const proposal: PolicyProposal = {
    category: "endpoint-quarantine",
    title: `Quarantine: ${[...(req.scope.routes ?? []), ...(req.scope.operations ?? [])].slice(0, 3).join(", ")}`.slice(0, 200),
    explanation: req.reason.slice(0, 4000),
    scope: req.scope,
    onMissingContext: "no-match",
    action: { type: "quarantine" },
    priority: 1000,
    evidence: [{ kind: "human", summary: req.reason.slice(0, 2000) }],
    confidence: req.confidence ?? 1,
    suggestedMode: "enforce",
    limitations: [],
    requiredVerification: [],
  };
  const draft = await createDraft(ctx, tx, { tenantId: req.tenantId, applicationId: req.applicationId, proposal, source: { kind: "incident-response", generatedBy: req.actor.type === "user" ? "human" : "deterministic", ref: req.incidentId }, incidentId: req.incidentId, origin: "quarantine", actor: req.actor, requestId: req.requestId });
  if (!draft.ok) return draft;
  const validated = await validatePolicy(ctx, tx, draft.value, req.actor);
  if (!validated.ok) return validated;
  if (validated.value.policy.status !== "VALIDATED") return fail(400, "validation_failed", "quarantine scope does not compile to a valid policy", validated.value.static.issues);
  let policy = validated.value.policy;

  const now = ctx.now();
  let quarantine: Quarantine = {
    id: newId("qrn"),
    tenantId: req.tenantId,
    applicationId: req.applicationId,
    incidentId: req.incidentId,
    state: "THREAT_IDENTIFIED",
    scope: Object.fromEntries(Object.entries(req.scope).filter((e): e is [string, string[]] => Array.isArray(e[1]))),
    reason: req.reason,
    policyId: policy.id,
    authorizedBy: "",
    owner: req.owner ?? null,
    operationalImpact: req.operationalImpact ?? "Requests matching the scope receive 503 until restoration.",
    reviewAt: now + req.reviewInHours * 3_600_000,
    restorationConditions: ["Fix implemented", "Security tests pass", "Regression tests pass", "Fixed version deployed", "Vulnerable instances drained", "Restoration authorized"],
    checklist: { fixImplemented: false, securityTestsPass: false, regressionTestsPass: false, fixedVersionDeployed: false, vulnerableInstancesDrained: false, restorationAuthorized: false },
    createdAt: now,
    updatedAt: now,
    restoredAt: null,
  };
  quarantine = await save(ctx, tx, quarantine, null);
  await audit(ctx, tx, { tenantId: req.tenantId, actor: req.actor, action: "quarantine.request", resourceType: "quarantine", resourceId: quarantine.id, applicationId: req.applicationId, requestId: req.requestId, detail: { scope: req.scope, incidentId: req.incidentId, authority: auth.decision } });
  await timeline(ctx, tx, req.tenantId, req.incidentId, "action", req.actor, `Quarantine requested (${auth.decision})`, { quarantineId: quarantine.id, scope: req.scope });

  const hash = actionHash(policy);
  const summary = `Quarantine ${endpoints} endpoint(s): ${req.reason}`.slice(0, 300);
  if (auth.decision === "needs-approval") {
    const pending = await transition(ctx, tx, policy, "PENDING_APPROVAL", req.actor);
    if (!pending.ok) return pending;
    policy = pending.value;
    const approval = await createApproval(ctx, tx, { tenantId: req.tenantId, applicationId: req.applicationId, kind: "quarantine", action: "block-endpoints", resourceType: "quarantine", resourceId: quarantine.id, policy, hash, summary, requestedBy: req.actor });
    await reflectContainment(ctx, tx, req.tenantId, req.incidentId, "requested", null, null, req.actor);
    return ok({ status: "pending-approval", quarantine, policy, approval, bundleRevision: null });
  }
  await createApproval(ctx, tx, { tenantId: req.tenantId, applicationId: req.applicationId, kind: "quarantine", action: "block-endpoints", resourceType: "quarantine", resourceId: quarantine.id, policy, hash, summary, requestedBy: req.actor, status: "approved" });
  const approved = await transition(ctx, tx, policy, "APPROVED", req.actor, { authorizationRef: `authority:${auth.grantId ?? "default"}` });
  if (!approved.ok) return approved;
  const started = await startQuarantine(ctx, tx, quarantine, approved.value, req.actor, `authority:${auth.grantId ?? "default"}`);
  if (!started.ok) return started;
  return ok({ status: "quarantining", ...started.value, approval: null });
}

/** Ships the quarantine policy. The quarantine is only QUARANTINING here: agents must confirm before it is QUARANTINED. */
export async function startQuarantine(ctx: Ctx, tx: Queryable, quarantine: Quarantine, policy: Policy, actor: Actor, authorizedBy: string): Promise<R<{ quarantine: Quarantine; policy: Policy; bundleRevision: number }>> {
  const active = await activatePolicy(ctx, tx, policy, "ENFORCING", actor);
  if (!active.ok) return active;
  const moved = await walk(ctx, tx, { ...quarantine, authorizedBy }, ["CONTAINMENT_AUTHORIZED", "QUARANTINING"], actor, active.value.bundleRevision);
  if (!moved.ok) return moved;
  await reflectContainment(ctx, tx, quarantine.tenantId, quarantine.incidentId, "requested", "CONTAINING", policy.id, actor);
  return ok({ quarantine: moved.value, policy: active.value.policy, bundleRevision: active.value.bundleRevision });
}

/**
 * Derives quarantine state from what agents actually report. Called after every ack / heartbeat. Agents that are not
 * live are ignored (they cannot serve traffic we know about), and with no live agent nothing is claimed.
 */
export async function reconcileQuarantines(ctx: Ctx, tx: Queryable, tenantId: string, applicationId: string, actor: Actor): Promise<void> {
  const open = await tx
    .select()
    .from(quarantines)
    .where(and(eq(quarantines.tenantId, tenantId), eq(quarantines.applicationId, applicationId), inArray(quarantines.state, ["QUARANTINING", "PARTIALLY_QUARANTINED", "QUARANTINE_FAILED"])))
    .for("update");
  if (open.length === 0) return;
  const live = await tx.select().from(agents).where(and(eq(agents.tenantId, tenantId), eq(agents.applicationId, applicationId), gt(agents.lastSeenAt, ctx.now() - ctx.config.agentLiveMs)));
  if (live.length === 0) return;
  for (const row of open) {
    if (row.bundleRevision === null) continue;
    const revision = row.bundleRevision;
    const activeCount = live.filter((a) => a.activeBundleRevision >= revision).length;
    const rejected = await tx
      .select({ agentId: deploymentReceipts.agentId })
      .from(deploymentReceipts)
      .where(and(eq(deploymentReceipts.applicationId, applicationId), gte(deploymentReceipts.revision, revision), eq(deploymentReceipts.status, "rejected")));
    const rejectedLive = live.filter((a) => a.activeBundleRevision < revision && rejected.some((r) => r.agentId === a.id)).length;
    const target: QuarantineState | null = activeCount === live.length ? "QUARANTINED" : activeCount > 0 ? "PARTIALLY_QUARANTINED" : rejectedLive === live.length ? "QUARANTINE_FAILED" : null;
    const current = quarantineOf(row);
    if (!target || target === current.state) continue;
    const path: QuarantineState[] = QUARANTINE_TRANSITIONS[current.state].includes(target) ? [target] : ["QUARANTINING", target];
    const moved = await walk(ctx, tx, current, path, actor);
    if (!moved.ok) continue;
    const reflect = { QUARANTINED: ["contained", "CONTAINED"], PARTIALLY_QUARANTINED: ["partial", "PARTIALLY_CONTAINED"], QUARANTINE_FAILED: ["failed", "CONTAINMENT_FAILED"] } as const;
    const [status, incidentState] = reflect[target as keyof typeof reflect];
    await reflectContainment(ctx, tx, tenantId, current.incidentId, status, incidentState, current.policyId, actor);
  }
}

/**
 * With no live agent nothing in-process can confirm a quarantine, but a rule confirmed at the customer's firewall blocks
 * the scope before it reaches the origin. The state becomes QUARANTINED; the view's `containment: "edge-only"` says how.
 */
export async function containAtEdge(ctx: Ctx, tx: Queryable, tenantId: string, applicationId: string, policyId: string, actor: Actor): Promise<void> {
  const [row] = await tx.select().from(quarantines).where(and(eq(quarantines.tenantId, tenantId), eq(quarantines.applicationId, applicationId), eq(quarantines.policyId, policyId), eq(quarantines.state, "QUARANTINING"))).for("update");
  if (!row) return;
  const confirmed = await tx.select({ provider: externalDeployments.provider }).from(externalDeployments).where(and(eq(externalDeployments.tenantId, tenantId), eq(externalDeployments.policyId, policyId), eq(externalDeployments.status, "active")));
  if (confirmed.length === 0) return;
  const live = await tx.select({ id: agents.id }).from(agents).where(and(eq(agents.tenantId, tenantId), eq(agents.applicationId, applicationId), gt(agents.lastSeenAt, ctx.now() - ctx.config.agentLiveMs))).limit(1);
  if (live.length > 0) return;
  const current = quarantineOf(row);
  const moved = await walk(ctx, tx, current, ["QUARANTINED"], actor);
  if (!moved.ok) return;
  const providers = confirmed.map((c) => c.provider);
  await audit(ctx, tx, { tenantId, actor, action: "quarantine.edge-contained", resourceType: "quarantine", resourceId: current.id, applicationId, detail: { containment: "edge-only", providers, policyId } });
  await reflectContainment(ctx, tx, tenantId, current.incidentId, "contained", "CONTAINED", policyId, actor);
  await timeline(ctx, tx, tenantId, current.incidentId, "action", actor, `Contained at the edge only (${providers.join(", ")}): no live agent has confirmed the quarantine`, { quarantineId: current.id, providers });
}

export async function updateChecklist(ctx: Ctx, tx: Queryable, quarantine: Quarantine, patch: Partial<RestorationChecklist>, actor: Actor, evidence?: string): Promise<Quarantine> {
  const checklist = { ...quarantine.checklist, ...patch };
  let next = await save(ctx, tx, { ...quarantine, checklist });
  await audit(ctx, tx, { tenantId: next.tenantId, actor, action: "quarantine.checklist", resourceType: "quarantine", resourceId: next.id, applicationId: next.applicationId, detail: { patch, evidence: evidence ?? null } });
  await timeline(ctx, tx, next.tenantId, next.incidentId, "evidence", actor, `Restoration checklist updated: ${Object.entries(patch).map(([k, v]) => `${k}=${v}`).join(", ")}`, evidence ? { evidence } : undefined);
  if (next.state === "QUARANTINED" && Object.values(patch).some(Boolean)) {
    const moved = await walk(ctx, tx, next, ["REMEDIATION_IN_PROGRESS"], actor);
    if (moved.ok) next = moved.value;
  }
  return next;
}

export async function requestRestoration(ctx: Ctx, tx: Queryable, quarantine: Quarantine, actor: Actor): Promise<R<{ quarantine: Quarantine; approval: ApprovalRow; missing: string[] }>> {
  if (quarantine.state === "RESTORED") return illegalTransition(quarantine.state, "READY_FOR_RESTORATION", QUARANTINE_TRANSITIONS[quarantine.state]);
  const policy = await loadPolicy(tx, quarantine.tenantId, quarantine.policyId);
  if (!policy) return notFound("quarantine policy");
  const [existing] = await tx.select().from(approvals).where(and(eq(approvals.tenantId, quarantine.tenantId), eq(approvals.resourceId, quarantine.id), eq(approvals.kind, "restoration"), eq(approvals.status, "pending"))).limit(1);
  const approval = existing ?? (await createApproval(ctx, tx, { tenantId: quarantine.tenantId, applicationId: quarantine.applicationId, kind: "restoration", action: "restore-endpoints", resourceType: "quarantine", resourceId: quarantine.id, policy, hash: restorationHash(quarantine, policy), summary: `Restore quarantined scope: ${quarantine.reason}`.slice(0, 300), requestedBy: actor }));
  await audit(ctx, tx, { tenantId: quarantine.tenantId, actor, action: "quarantine.request-restoration", resourceType: "quarantine", resourceId: quarantine.id, applicationId: quarantine.applicationId, detail: { approvalId: approval.id } });
  return ok({ quarantine, approval, missing: missingItems(quarantine.checklist) });
}

export const restorationHash = (quarantine: Quarantine, policy: Policy): string => `restore:${quarantine.id}:${actionHash(policy)}`;

export async function restore(ctx: Ctx, tx: Queryable, quarantine: Quarantine, actor: Actor, requestId?: string | null): Promise<R<{ quarantine: Quarantine; policy: Policy; bundleRevision: number | null }>> {
  const deny = async (reason: string) => audit(ctx, tx, { tenantId: quarantine.tenantId, actor, action: "quarantine.restore", resourceType: "quarantine", resourceId: quarantine.id, applicationId: quarantine.applicationId, requestId, outcome: "denied", detail: { reason } });
  const missing = missingItems(quarantine.checklist);
  if (missing.length > 0) {
    await deny(`checklist incomplete: ${missing.join(",")}`);
    return fail(409, "checklist_incomplete", "restoration requires every checklist item, including explicit authorization", { missing });
  }
  const auth = await authorize(ctx, tx, { tenantId: quarantine.tenantId, applicationId: quarantine.applicationId, action: "restore-endpoints", actor, requestId, context: { endpoints: (quarantine.scope.routes?.length ?? 0) + (quarantine.scope.operations?.length ?? 0) } });
  if (auth.decision === "forbidden") return fail(403, "authority_forbidden", 'authority for restore-endpoints is "never"', { action: "restore-endpoints", reason: auth.reason });
  const path: QuarantineState[] = quarantine.state === "READY_FOR_RESTORATION" ? ["RESTORED"] : quarantine.state === "VERIFYING" ? ["READY_FOR_RESTORATION", "RESTORED"] : ["VERIFYING", "READY_FOR_RESTORATION", "RESTORED"];
  const moved = await walk(ctx, tx, quarantine, path, actor);
  if (!moved.ok) {
    await deny(`illegal state ${quarantine.state}`);
    return moved;
  }
  const policy = await loadPolicy(tx, quarantine.tenantId, quarantine.policyId, true);
  if (!policy) return notFound("quarantine policy");
  const revoked = await revokePolicy(ctx, tx, policy, actor, "quarantine restored", requestId);
  if (!revoked.ok) return revoked;
  await reflectContainment(ctx, tx, quarantine.tenantId, quarantine.incidentId, "restored", null, policy.id, actor);
  await audit(ctx, tx, { tenantId: quarantine.tenantId, actor, action: "quarantine.restore", resourceType: "quarantine", resourceId: quarantine.id, applicationId: quarantine.applicationId, requestId, detail: { bundleRevision: revoked.value.bundleRevision } });
  return ok({ quarantine: moved.value, policy: revoked.value.policy, bundleRevision: revoked.value.bundleRevision });
}

export interface Decision {
  approval: ApprovalRow;
  policy?: Policy;
  quarantine?: Quarantine;
}

/** Single-use, bound decision. The row lock plus the status check make a replayed or concurrent decision lose. */
export async function decideApproval(ctx: Ctx, tx: Queryable, tenantId: string, id: string, decision: "approved" | "rejected", presentedHash: string | null, actor: Actor, comment: string | undefined, requestId?: string | null): Promise<R<Decision>> {
  const [row] = await tx.select().from(approvals).where(and(eq(approvals.id, id), eq(approvals.tenantId, tenantId))).for("update");
  if (!row) return notFound("approval");
  const deny = async (code: string) => audit(ctx, tx, { tenantId, actor, action: `approval.${decision === "approved" ? "approve" : "reject"}`, resourceType: "approval", resourceId: id, applicationId: row.applicationId, requestId, outcome: "denied", detail: { code } });
  if (row.status !== "pending") {
    await deny("approval_already_decided");
    return fail(409, "approval_already_decided", `approval is already ${row.status}`);
  }
  if (row.expiresAt <= ctx.now()) {
    await tx.update(approvals).set({ status: "expired" }).where(eq(approvals.id, id));
    return fail(409, "approval_expired", "approval has expired");
  }
  const policy = row.policyId ? await loadPolicy(tx, tenantId, row.policyId, true) : null;
  if (!policy) return notFound("approval target");
  const loaded = row.resourceType === "quarantine" ? await loadQuarantine(tx, tenantId, row.resourceId, true) : null;
  if (decision === "approved") {
    const current = row.kind === "restoration" && loaded ? restorationHash(loaded.quarantine, policy) : row.kind === "external-deployment" ? externalHash(policy) : actionHash(policy);
    if (presentedHash !== row.actionHash || current !== row.actionHash || policy.revision !== row.policyRevision) {
      await deny("approval_binding_mismatch");
      return fail(409, "approval_binding_mismatch", "approval is not bound to the current content of its target");
    }
  }
  const [decided] = await tx.update(approvals).set({ status: decision, decidedBy: `${actor.type}:${actor.id}`, decidedAt: ctx.now(), comment: comment ?? null }).where(eq(approvals.id, id)).returning();
  if (!decided) throw new Error("approval update returned no row");
  await audit(ctx, tx, { tenantId, actor, action: `approval.${decision === "approved" ? "approve" : "reject"}`, resourceType: "approval", resourceId: id, applicationId: row.applicationId, requestId, detail: { kind: row.kind, resourceType: row.resourceType, resourceId: row.resourceId, policyRevision: row.policyRevision } });
  ctx.events.publish({ type: "approval.decided", tenantId, applicationId: row.applicationId, data: { approval: decided } });
  const out: Decision = { approval: decided };

  if (row.kind === "external-deployment") {
    await decideExternalApproval(ctx, tx, policy, id, decision, actor, requestId);
    out.policy = policy;
    return ok(out);
  }
  if (row.kind === "restoration") {
    if (!loaded) return notFound("quarantine");
    out.quarantine = decision === "approved" ? await updateChecklist(ctx, tx, loaded.quarantine, { restorationAuthorized: true }, actor, `approval ${id}`) : loaded.quarantine;
    return ok(out);
  }
  if (decision === "rejected") {
    const rejected = await transition(ctx, tx, policy, "REJECTED", actor, {}, requestId);
    if (!rejected.ok) return rejected;
    out.policy = rejected.value;
    if (loaded) out.quarantine = loaded.quarantine;
    return ok(out);
  }
  const approved = await transition(ctx, tx, policy, "APPROVED", actor, { authorizationRef: `approval:${id}` }, requestId);
  if (!approved.ok) return approved;
  out.policy = approved.value;
  if (row.kind === "quarantine") {
    if (!loaded) return notFound("quarantine");
    const started = await startQuarantine(ctx, tx, loaded.quarantine, approved.value, actor, `approval:${id}`);
    if (!started.ok) return started;
    out.policy = started.value.policy;
    out.quarantine = started.value.quarantine;
  }
  return ok(out);
}
