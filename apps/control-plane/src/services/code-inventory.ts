import { newId, type Queryable } from "@immune/db";
import { codeInventories, codeInventoryProposals, codeInventoryPublishes, policies } from "@immune/db/schema";
import { translateCloudflare } from "@immune/enforcer-cloudflare";
import { translateVercel } from "@immune/enforcer-vercel";
import { validatePolicyStatic } from "@immune/policy-engine";
import { type Policy, type PolicyProposal, PolicyProposalSchema, type PolicyStatus } from "@immune/policy-schema";
import type { CodeInventoryPublish, Endpoint, Manifest, ManifestDiff } from "@immune/repo-inventory/contract";
import { diffManifests } from "@immune/repo-inventory/diff";
import { proposeRules, type RuleProposal } from "@immune/repo-inventory/rules";
import { ok } from "@immune/shared-types";
import { and, desc, eq, inArray, notInArray } from "drizzle-orm";
import { type Actor, audit, type Ctx, lockApp, notFound, type R } from "../core";
import { createDraft, policyOf, reviseDraft, revokePolicy } from "./policies";

export type CodeProposalRow = typeof codeInventoryProposals.$inferSelect;
type Edge = NonNullable<CodeProposalRow["edge"]>;

/** The methods a firewall rule can name; a method allowlist is deployed as a deny of the rest of this list. */
const CLOSED_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] as const;
const ACTIVE: ReadonlySet<PolicyStatus> = new Set<PolicyStatus>(["SHADOW", "ENFORCING"]);
const CLOSED: ReadonlySet<PolicyStatus> = new Set<PolicyStatus>(["REVOKED", "SUPERSEDED"]);
const REVISABLE: ReadonlySet<PolicyStatus> = new Set<PolicyStatus>(["DRAFT", "VALIDATION_FAILED", "REJECTED"]);
/** Ordinal restatement of the scan's own confidence; "low" never reaches a policy. */
const CONFIDENCE = { high: 0.9, medium: 0.7 } as const;
const DIFF_LIST_LIMIT = 100;
const MAX_REASON = 500;

const NOT_EXPRESSIBLE: Record<Exclude<RuleProposal["kind"], "method-allowlist">, string> = {
  "content-type-allowlist":
    "Not deployable today: the rule must block a request whose Content-Type is present and outside a list. The Vercel and Cloudflare translators only express method, path, IP, country, ASN and user agent conditions, so a policy with this condition would be refused at the edge.",
  "require-credentials":
    "Not deployable today: the rule must block a request that has neither a Cookie nor an Authorization header. The policy language refuses conditions on those two headers, and the edge translators have no header conditions.",
  "unlisted-route":
    "Not deployable today: the rule is \"every path under a prefix except the listed routes\". A policy scope lists the routes it applies to and cannot exclude routes, and the edge translators have no negated path match.",
};

const sameSet = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((m) => b.includes(m));
const variantOf = (rule: RuleProposal): string => (rule.kind === "content-type-allowlist" ? `${(rule.methods ?? []).join(",")}|${(rule.contentTypes ?? []).join(",")}` : "");
const keyOf = (kind: string, route: string, variant: string): string => JSON.stringify([kind, route, variant]);

interface Plan {
  rule: RuleProposal;
  variant: string;
  deniedMethods: string[];
  /** Null when no policy may be drafted for this rule; `reason` then says why. */
  proposal: PolicyProposal | null;
  reason: string | null;
  edge: Edge | null;
}

function edgeOf(candidate: PolicyProposal): Edge {
  const bundled = { id: "pol_candidate", revision: 1, category: candidate.category, title: candidate.title, scope: candidate.scope, conditions: candidate.conditions, onMissingContext: candidate.onMissingContext, priority: candidate.priority, action: candidate.action, mode: "enforce" as const };
  const vercel = translateVercel(bundled);
  const cloudflare = translateCloudflare(bundled);
  const reasons = [...(vercel.status === "translated" ? [] : vercel.reasons.map((r) => `vercel: ${r}`)), ...(cloudflare.status === "translated" ? [] : cloudflare.reasons.map((r) => `cloudflare: ${r}`))];
  return { vercel: vercel.status === "translated", cloudflare: cloudflare.status === "translated", reasons: reasons.map((r) => r.slice(0, 300)) };
}

function plan(rule: RuleProposal, publish: Pick<CodeInventoryPublish, "commit" | "repository">): Plan {
  const variant = variantOf(rule);
  const base = { rule, variant, deniedMethods: [], proposal: null, edge: null };
  if (rule.kind !== "method-allowlist") return { ...base, reason: NOT_EXPRESSIBLE[rule.kind] };
  const allowed = rule.methods ?? [];
  const deniedMethods = CLOSED_METHODS.filter((m) => !allowed.some((a) => a === m));
  if (deniedMethods.length === 0) return { ...base, reason: "Nothing to deploy: the code accepts every method a firewall rule can name on this route." };
  if (rule.confidence === "low" || rule.suggestedAction !== "deny") {
    return { ...base, deniedMethods, reason: `Not proposed as a block: the scan is not sure about this route (confidence ${rule.confidence}, suggested action ${rule.suggestedAction}). Resolve what the scan could not read and publish again.` };
  }
  const parsed = PolicyProposalSchema.safeParse({
    category: "application",
    title: `Allow only ${allowed.join(", ")} on ${rule.route}`.slice(0, 200),
    explanation: `${rule.rationale} Deployed as a deny of ${deniedMethods.join(", ")} on this route.`.slice(0, 2000),
    scope: { routes: [rule.route], methods: deniedMethods },
    action: { type: "deny" },
    evidence: [{ kind: "research", summary: `Static scan of ${publish.repository} at ${publish.commit}: ${rule.source.file}:${rule.source.line} declares ${allowed.join(", ")} for ${rule.route}.`.slice(0, 1000), ref: `code-inventory:${publish.commit}` }],
    confidence: CONFIDENCE[rule.confidence],
    suggestedMode: "enforce",
    limitations: ["The rule is as current as the last published manifest: a method added to this route in code needs a new publish before it is allowed."],
  });
  if (!parsed.success) return { ...base, deniedMethods, reason: `Not deployable: the route cannot be written as a policy scope (${parsed.error.issues[0]?.message ?? "invalid"}).`.slice(0, MAX_REASON) };
  const candidate = parsed.data;
  const checked = validatePolicyStatic({ id: "pol_candidate", revision: 1, category: candidate.category, title: candidate.title, scope: candidate.scope, conditions: candidate.conditions, action: candidate.action, mode: candidate.suggestedMode });
  if (!checked.ok) return { ...base, deniedMethods, reason: `Not deployable: static validation refused the policy (${checked.issues.map((i) => i.message).join("; ")}).`.slice(0, MAX_REASON) };
  return { ...base, deniedMethods, proposal: candidate, reason: null, edge: edgeOf(candidate) };
}

const brief = (e: Endpoint) => ({ method: e.method, route: e.route, file: e.source.file, line: e.source.line });

function boundedDiff(diff: ManifestDiff) {
  return {
    counts: { added: diff.added.length, removed: diff.removed.length, changed: diff.changed.length },
    added: diff.added.slice(0, DIFF_LIST_LIMIT).map(brief),
    removed: diff.removed.slice(0, DIFF_LIST_LIMIT).map(brief),
    changed: diff.changed.slice(0, DIFF_LIST_LIMIT).map((c) => ({ ...brief(c.endpoint), changes: c.changes })),
  };
}

const EMPTY_MANIFEST: Manifest = { schemaVersion: 1, endpoints: [], unresolved: [], stats: { filesScanned: 0, filesSkipped: 0, truncated: false } };

export interface PublishOutcome {
  publishId: string;
  applied: boolean;
  commit: string;
  endpoints: number;
  unresolved: number;
  diff: ReturnType<typeof boundedDiff>;
  proposals: { drafted: number; revised: number; unchanged: number; recommendations: number; deferred: number; stale: number; withdrawn: number };
}

export interface ReceiveInput {
  tenantId: string;
  applicationId: string;
  publish: CodeInventoryPublish;
  actor: Actor;
  requestId: string;
}

async function policiesById(tx: Queryable, tenantId: string, ids: readonly string[]): Promise<Map<string, Policy>> {
  const out = new Map<string, Policy>();
  if (ids.length === 0) return out;
  const rows = await tx.select({ data: policies.data }).from(policies).where(and(eq(policies.tenantId, tenantId), inArray(policies.id, [...ids])));
  for (const row of rows) {
    const policy = policyOf(row);
    out.set(policy.id, policy);
  }
  return out;
}

/**
 * A row whose replacement draft went through the lifecycle: activating it superseded the stale policy, so the
 * replacement is now the policy of the rule. Pure, so reads show it before the next publish writes it down.
 */
export function settled(row: CodeProposalRow, known: ReadonlyMap<string, Policy>): CodeProposalRow {
  const current = row.policyId ? known.get(row.policyId) : undefined;
  const revision = row.revisionPolicyId ? known.get(row.revisionPolicyId) : undefined;
  if (row.revisionPolicyId && (!revision || CLOSED.has(revision.status))) return { ...row, revisionPolicyId: null };
  if (revision && ACTIVE.has(revision.status) && (!current || CLOSED.has(current.status))) return { ...row, policyId: revision.id, revisionPolicyId: null, staleSince: null, staleReason: null };
  return row;
}

/**
 * Brings the proposal rows of one application in line with the rules a manifest justifies. Caller holds the
 * application lock. Nothing here activates, changes or revokes a policy that is SHADOW or ENFORCING: when the code
 * stops agreeing with one, the row is flagged and a replacement DRAFT is proposed through the ordinary pipeline.
 */
async function syncProposals(ctx: Ctx, tx: Queryable, input: ReceiveInput, manifest: Manifest): Promise<PublishOutcome["proposals"]> {
  const { tenantId, applicationId, publish } = input;
  const now = ctx.now();
  const actor: Actor = { type: "system", id: `code-inventory:${publish.commit}` };
  const source = { kind: "system" as const, generatedBy: "deterministic" as const, ref: `code-inventory:${publish.commit}` };
  const scope = and(eq(codeInventoryProposals.tenantId, tenantId), eq(codeInventoryProposals.applicationId, applicationId));
  const stored = await tx.select().from(codeInventoryProposals).where(scope).for("update");
  const known = await policiesById(tx, tenantId, stored.flatMap((r) => [r.policyId, r.revisionPolicyId]).filter((id): id is string => id !== null));
  const existing = new Map(stored.map((r) => [keyOf(r.kind, r.route, r.variant), settled(r, known)]));
  const totals = { drafted: 0, revised: 0, unchanged: 0, recommendations: 0, deferred: 0, stale: 0, withdrawn: 0 };
  let budget = ctx.config.codeInventory.maxDraftsPerPublish;
  const rowWhere = (id: string) => and(eq(codeInventoryProposals.id, id), eq(codeInventoryProposals.tenantId, tenantId));

  const draft = async (p: PolicyProposal, supersedes?: string): Promise<string | null> => {
    if (budget <= 0) return null;
    const created = await createDraft(ctx, tx, { tenantId, applicationId, proposal: p, source, supersedes, origin: "code-inventory", actor, requestId: input.requestId });
    if (!created.ok) return null;
    budget--;
    totals.drafted++;
    return created.value.id;
  };
  const revoke = async (policy: Policy, reason: string): Promise<void> => {
    await revokePolicy(ctx, tx, policy, actor, reason, input.requestId);
  };
  /** Makes an open, not yet active policy say what the manifest says now. Returns the policy id that carries it. */
  const align = async (policy: Policy, p: PolicyProposal, supersedes?: string): Promise<string | null> => {
    if (REVISABLE.has(policy.status)) {
      const revised = await reviseDraft(ctx, tx, policy, p, actor);
      if (revised.ok) totals.revised++;
      return revised.ok ? policy.id : null;
    }
    await revoke(policy, "replaced by a newer code manifest");
    return draft(p, supersedes);
  };

  const seen = new Set<string>();
  for (const rule of proposeRules(manifest)) {
    const planned = plan(rule, publish);
    const key = keyOf(rule.kind, rule.route, planned.variant);
    if (seen.has(key)) continue;
    seen.add(key);
    const row = existing.get(key);
    const current = row?.policyId ? known.get(row.policyId) : undefined;
    const revision = row?.revisionPolicyId ? known.get(row.revisionPolicyId) : undefined;
    const fields = { rule: { ...rule }, deniedMethods: planned.deniedMethods, edge: planned.edge, commit: publish.commit, lastSeenAt: now };
    const fresh = { policyId: null as string | null, revisionPolicyId: null as string | null, reason: planned.reason, staleSince: null as number | null, staleReason: null as string | null };

    if (current && ACTIVE.has(current.status)) {
      const agrees = planned.proposal !== null && sameSet(current.scope.methods ?? [], planned.deniedMethods);
      fresh.policyId = current.id;
      fresh.reason = null;
      if (agrees) {
        if (revision && !ACTIVE.has(revision.status)) await revoke(revision, "the code agrees again with the active policy");
        totals.unchanged++;
      } else {
        fresh.staleSince = row?.staleSince ?? now;
        const blocked = (current.scope.methods ?? []).filter((m) => !planned.deniedMethods.includes(m));
        fresh.staleReason = (planned.proposal ? `The code changed since this rule was approved: it blocks ${(current.scope.methods ?? []).join(", ")} on ${rule.route}, and the manifest at ${publish.commit} would block ${planned.deniedMethods.join(", ")}.${blocked.length > 0 ? ` ${blocked.join(", ")} is declared in code now and is still blocked by the active rule.` : ""} The active rule was left untouched; review the replacement draft.` : `The code changed since this rule was approved and no replacement can be proposed (${planned.reason ?? "no reason recorded"}). The active rule was left untouched; review and revoke it if it no longer applies.`).slice(0, MAX_REASON);
        if (planned.proposal) fresh.revisionPolicyId = revision && !CLOSED.has(revision.status) ? (sameSet(revision.scope.methods ?? [], planned.deniedMethods) ? revision.id : await align(revision, planned.proposal, current.id)) : await draft(planned.proposal, current.id);
        else if (revision && !ACTIVE.has(revision.status)) await revoke(revision, "the code manifest no longer justifies a replacement");
        totals.stale++;
      }
    } else if (current && CLOSED.has(current.status) && sameSet(current.scope.methods ?? [], planned.deniedMethods)) {
      // Revoked by a person with the same content: the same rule is not proposed again on every push.
      fresh.policyId = current.id;
      fresh.reason = null;
      totals.unchanged++;
    } else if (planned.proposal) {
      const open = current && !CLOSED.has(current.status) ? current : undefined;
      if (open && sameSet(open.scope.methods ?? [], planned.deniedMethods)) {
        fresh.policyId = open.id;
        totals.unchanged++;
      } else {
        fresh.policyId = open ? await align(open, planned.proposal) : await draft(planned.proposal);
        if (fresh.policyId === null) {
          fresh.reason = `Not drafted yet: this publish reached its limit of ${ctx.config.codeInventory.maxDraftsPerPublish} new draft policies. The next publish drafts it.`;
          totals.deferred++;
        }
      }
    } else {
      if (current && !CLOSED.has(current.status)) await revoke(current, "the code manifest no longer justifies this rule");
      totals.recommendations++;
    }

    if (row) await tx.update(codeInventoryProposals).set({ ...fields, ...fresh }).where(rowWhere(row.id));
    else await tx.insert(codeInventoryProposals).values({ id: newId("cip"), tenantId, applicationId, kind: rule.kind, route: rule.route, variant: planned.variant, firstSeenAt: now, ...fields, ...fresh });
  }

  for (const [key, row] of existing) {
    if (seen.has(key)) continue;
    const current = row.policyId ? known.get(row.policyId) : undefined;
    const revision = row.revisionPolicyId ? known.get(row.revisionPolicyId) : undefined;
    if (revision && !ACTIVE.has(revision.status) && !CLOSED.has(revision.status)) await revoke(revision, "the code manifest no longer declares this rule");
    if (current && ACTIVE.has(current.status)) {
      const staleReason = `The manifest at ${publish.commit} no longer justifies this rule: the endpoint ${row.route} was removed from the code or now accepts every method. The active rule was left untouched; review and revoke it if it no longer applies.`.slice(0, MAX_REASON);
      await tx.update(codeInventoryProposals).set({ policyId: current.id, revisionPolicyId: null, staleSince: row.staleSince ?? now, staleReason, lastSeenAt: row.lastSeenAt }).where(rowWhere(row.id));
      totals.stale++;
      continue;
    }
    if (current && !CLOSED.has(current.status)) await revoke(current, "the code manifest no longer declares this rule");
    await tx.delete(codeInventoryProposals).where(rowWhere(row.id));
    totals.withdrawn++;
  }
  return totals;
}

/**
 * Stores a manifest published by CI and derives rule proposals from it. The manifest is data: its routes end up
 * as bound parameters and as policy scope values checked by the policy schema, never as code or SQL text.
 */
export async function receiveCodeInventory(ctx: Ctx, input: ReceiveInput): Promise<R<PublishOutcome>> {
  const { tenantId, applicationId, publish } = input;
  const generatedAt = Date.parse(publish.generatedAt);
  const outcome = await ctx.db.transaction(async (tx) => {
    if (!(await lockApp(tx, tenantId, applicationId))) return null;
    const now = ctx.now();
    const where = and(eq(codeInventories.applicationId, applicationId), eq(codeInventories.tenantId, tenantId));
    const [inForce] = await tx.select().from(codeInventories).where(where).limit(1);
    // Validated with ManifestSchema when it was received.
    const previous = inForce ? (inForce.manifest as Manifest) : EMPTY_MANIFEST;
    // CI jobs finish out of order: a manifest generated before the one in force is recorded and changes nothing.
    const applied = !inForce || generatedAt >= inForce.generatedAt;
    const diff = boundedDiff(diffManifests(previous, publish.manifest));
    const publishId = newId("cpb");
    const head = { commit: publish.commit, ref: publish.ref, repository: publish.repository, generatedAt, receivedAt: now };
    const proposals = applied ? await syncProposals(ctx, tx, input, publish.manifest) : { drafted: 0, revised: 0, unchanged: 0, recommendations: 0, deferred: 0, stale: 0, withdrawn: 0 };
    if (applied) {
      await tx
        .insert(codeInventories)
        .values({ applicationId, tenantId, publishId, ...head, manifest: publish.manifest })
        .onConflictDoUpdate({ target: codeInventories.applicationId, set: { publishId, ...head, manifest: publish.manifest }, setWhere: eq(codeInventories.tenantId, tenantId) });
    }
    await tx.insert(codeInventoryPublishes).values({ id: publishId, tenantId, applicationId, ...head, applied, endpoints: publish.manifest.endpoints.length, unresolved: publish.manifest.unresolved.length, diff, summary: { proposals, truncated: publish.manifest.stats.truncated, filesScanned: publish.manifest.stats.filesScanned } });
    const history = and(eq(codeInventoryPublishes.tenantId, tenantId), eq(codeInventoryPublishes.applicationId, applicationId));
    const kept = await tx.select({ id: codeInventoryPublishes.id }).from(codeInventoryPublishes).where(history).orderBy(desc(codeInventoryPublishes.receivedAt), desc(codeInventoryPublishes.id)).limit(ctx.config.codeInventory.historyKept);
    await tx.delete(codeInventoryPublishes).where(and(history, notInArray(codeInventoryPublishes.id, kept.map((k) => k.id))));
    await audit(ctx, tx, { tenantId, actor: input.actor, action: "code-inventory.publish", resourceType: "application", resourceId: applicationId, applicationId, requestId: input.requestId, detail: { publishId, commit: publish.commit, ref: publish.ref, repository: publish.repository, applied, endpoints: publish.manifest.endpoints.length, diff: diff.counts, proposals } });
    return { publishId, applied, commit: publish.commit, endpoints: publish.manifest.endpoints.length, unresolved: publish.manifest.unresolved.length, diff, proposals } satisfies PublishOutcome;
  });
  if (!outcome) return notFound("application");
  ctx.events.publish({ type: "code-inventory.received", tenantId, applicationId, data: { ...outcome, ref: publish.ref, repository: publish.repository } });
  return ok(outcome);
}

export async function codeInventoryView(ctx: Ctx, tenantId: string, applicationId: string) {
  const [inForce] = await ctx.db.select().from(codeInventories).where(and(eq(codeInventories.applicationId, applicationId), eq(codeInventories.tenantId, tenantId))).limit(1);
  const history = await ctx.db
    .select()
    .from(codeInventoryPublishes)
    .where(and(eq(codeInventoryPublishes.tenantId, tenantId), eq(codeInventoryPublishes.applicationId, applicationId)))
    .orderBy(desc(codeInventoryPublishes.receivedAt), desc(codeInventoryPublishes.id))
    .limit(ctx.config.codeInventory.historyKept);
  const publishes = history.map(({ tenantId: _tenantId, applicationId: _applicationId, ...publish }) => publish);
  return {
    applicationId,
    current: inForce ? { publishId: inForce.publishId, commit: inForce.commit, ref: inForce.ref, repository: inForce.repository, generatedAt: inForce.generatedAt, receivedAt: inForce.receivedAt, manifest: inForce.manifest } : null,
    lastPublish: publishes[0] ?? null,
    history: publishes,
  };
}

export async function codeProposalRows(ctx: Ctx, tenantId: string, applicationId: string, limit: number): Promise<{ rows: CodeProposalRow[]; policies: Map<string, Policy> }> {
  const stored = await ctx.db
    .select()
    .from(codeInventoryProposals)
    .where(and(eq(codeInventoryProposals.tenantId, tenantId), eq(codeInventoryProposals.applicationId, applicationId)))
    .orderBy(desc(codeInventoryProposals.lastSeenAt), codeInventoryProposals.route, codeInventoryProposals.kind, codeInventoryProposals.variant)
    .limit(limit);
  const known = await policiesById(ctx.db, tenantId, stored.flatMap((r) => [r.policyId, r.revisionPolicyId]).filter((id): id is string => id !== null));
  return { rows: stored.map((r) => settled(r, known)), policies: known };
}
