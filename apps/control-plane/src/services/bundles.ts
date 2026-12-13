import type { Queryable } from "@immune/db";
import { newId } from "@immune/db";
import { agents, applications, baselineRevisions, baselines, deploymentReceipts, policies, policyBundles, signingKeys } from "@immune/db/schema";
import { type BehaviorProfile, BehaviorProfileSchema, BUNDLE_SCHEMA_VERSION, type BundledPolicy, BundledPolicySchema, type Policy, type PolicyBundle, type SignedBundle, SignedBundleSchema } from "@immune/policy-schema";
import { generateSigningKey, newNonce, signBundle, type TrustedKey } from "@immune/security";
import type { DistributionState } from "@immune/shared-types";
import { and, desc, eq, gt, inArray, ne } from "drizzle-orm";
import { type Ctx, lockApp } from "../core";

export const toBundled = (p: Policy, mode: "shadow" | "enforce" = p.mode): BundledPolicy =>
  BundledPolicySchema.parse({
    id: p.id,
    revision: p.revision,
    category: p.category,
    title: p.title,
    scope: p.scope,
    conditions: p.conditions,
    onMissingContext: p.onMissingContext,
    action: p.action,
    mode,
    priority: p.priority,
    expiresAt: p.expiresAt,
    incidentId: p.incidentId,
  });

export async function activePolicies(q: Queryable, tenantId: string, applicationId: string): Promise<Policy[]> {
  const rows = await q
    .select({ data: policies.data })
    .from(policies)
    .where(and(eq(policies.tenantId, tenantId), eq(policies.applicationId, applicationId), inArray(policies.status, ["SHADOW", "ENFORCING"])))
    .orderBy(policies.id);
  return rows.map((r) => r.data as unknown as Policy);
}

export async function ensureActiveKey(q: Queryable, now: number): Promise<typeof signingKeys.$inferSelect> {
  const [active] = await q.select().from(signingKeys).where(eq(signingKeys.status, "active")).limit(1);
  if (active) return active;
  const key = generateSigningKey();
  const [row] = await q
    .insert(signingKeys)
    .values({ keyId: key.keyId, alg: key.alg, publicKeyPem: key.publicKeyPem, privateKeyPem: key.privateKeyPem, status: "active", createdAt: now, activatedAt: now })
    .returning();
  if (!row) throw new Error("signing key insert returned no row");
  return row;
}

/** Every key an agent must accept: the active one and any published-but-not-yet-used successor. */
export async function trustedKeys(q: Queryable, now: number): Promise<Record<string, TrustedKey>> {
  await ensureActiveKey(q, now);
  const rows = await q.select().from(signingKeys).where(ne(signingKeys.status, "retired"));
  return Object.fromEntries(rows.map((k) => [k.keyId, { alg: k.alg as TrustedKey["alg"], publicKeyPem: k.publicKeyPem }]));
}

/**
 * Two-step rotation so no agent ever sees a signature from a key it was not told about: the first call publishes a
 * `next` key (agents pick it up in trustedKeys on their next register), the second starts signing with it.
 */
export async function rotateKey(q: Queryable, now: number): Promise<{ published: string; activated: string | null }> {
  const [next] = await q.select().from(signingKeys).where(eq(signingKeys.status, "next")).limit(1);
  if (!next) {
    const key = generateSigningKey();
    await q.insert(signingKeys).values({ keyId: key.keyId, alg: key.alg, publicKeyPem: key.publicKeyPem, privateKeyPem: key.privateKeyPem, status: "next", createdAt: now });
    return { published: key.keyId, activated: null };
  }
  await q.update(signingKeys).set({ status: "retired", retiredAt: now }).where(eq(signingKeys.status, "active"));
  await q.update(signingKeys).set({ status: "active", activatedAt: now }).where(eq(signingKeys.keyId, next.keyId));
  return { published: next.keyId, activated: next.keyId };
}

/**
 * Cuts the next bundle = full desired state of one application. Must run inside the transaction that changed the
 * desired state. The application row lock makes revisions strictly increasing and guarantees a later revision never
 * carries an older view of the policies.
 */
export async function cutBundle(ctx: Ctx, tx: Queryable, tenantId: string, applicationId: string, reason: string): Promise<number> {
  const app = await lockApp(tx, tenantId, applicationId);
  if (!app) throw new Error(`cutBundle: application ${applicationId} not found in tenant`);
  const now = ctx.now();
  const revision = app.bundleRevision + 1;
  const active = await activePolicies(tx, tenantId, applicationId);
  const bundled = active.map((p) => toBundled(p));

  const [pointer] = await tx.select().from(baselines).where(and(eq(baselines.applicationId, applicationId), eq(baselines.tenantId, tenantId))).limit(1);
  let behaviorProfile: BehaviorProfile | undefined;
  if (pointer?.approvedRevisionId) {
    const [rev] = await tx.select({ profile: baselineRevisions.profile }).from(baselineRevisions).where(eq(baselineRevisions.id, pointer.approvedRevisionId)).limit(1);
    const parsed = rev ? BehaviorProfileSchema.safeParse(rev.profile) : undefined;
    if (parsed?.success) behaviorProfile = parsed.data;
  }

  const bundle: PolicyBundle = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    tenantId,
    applicationId,
    revision,
    issuedAt: now,
    notBefore: now,
    expiresAt: now + ctx.config.bundleTtlSeconds * 1000,
    minAgentVersion: "0.1.0",
    nonce: newNonce(),
    policies: bundled,
    behaviorProfile,
    protectionPaused: app.protectionPaused,
  };
  const key = await ensureActiveKey(tx, now);
  const signed = signBundle(bundle, { keyId: key.keyId, alg: key.alg as SignedBundle["alg"], privateKeyPem: key.privateKeyPem });
  await tx.insert(policyBundles).values({
    id: newId("bnd"),
    tenantId,
    applicationId,
    revision,
    keyId: key.keyId,
    alg: key.alg,
    issuedAt: now,
    expiresAt: bundle.expiresAt,
    policyIds: bundled.map((p) => p.id),
    protectionPaused: app.protectionPaused,
    baselineId: pointer?.approvedRevisionId ?? null,
    reason,
    signed,
  });
  await tx.update(applications).set({ bundleRevision: revision, updatedAt: now }).where(eq(applications.id, applicationId));
  ctx.events.publish({ type: "bundle.published", tenantId, applicationId, data: { revision, policyCount: bundled.length, protectionPaused: app.protectionPaused, reason } });
  return revision;
}

export async function latestBundle(q: Queryable, tenantId: string, applicationId: string, after: number) {
  const [row] = await q
    .select()
    .from(policyBundles)
    .where(and(eq(policyBundles.tenantId, tenantId), eq(policyBundles.applicationId, applicationId), gt(policyBundles.revision, after)))
    .orderBy(desc(policyBundles.revision))
    .limit(1);
  return row ?? null;
}

export const signedOf = (row: typeof policyBundles.$inferSelect): SignedBundle => SignedBundleSchema.parse(row.signed);

const RANK: Record<string, number> = { pending: 0, distributed: 1, received: 2, rejected: 2, active: 3, "enforcement-verified": 4 };

/** Receipts only move forward, except that an agent can still reject a bundle it merely received. */
export async function recordReceipt(tx: Queryable, r: { tenantId: string; applicationId: string; revision: number; agentId: string; status: string; reason?: string | null; at: number }): Promise<void> {
  const [existing] = await tx
    .select()
    .from(deploymentReceipts)
    .where(and(eq(deploymentReceipts.applicationId, r.applicationId), eq(deploymentReceipts.revision, r.revision), eq(deploymentReceipts.agentId, r.agentId)))
    .limit(1);
  if (!existing) {
    await tx.insert(deploymentReceipts).values({ ...r, reason: r.reason ?? null }).onConflictDoNothing();
    return;
  }
  const forward = (RANK[r.status] ?? 0) > (RANK[existing.status] ?? 0) || (r.status === "rejected" && (RANK[existing.status] ?? 0) <= 2);
  if (!forward) return;
  await tx
    .update(deploymentReceipts)
    .set({ status: r.status, reason: r.reason ?? null, at: r.at })
    .where(and(eq(deploymentReceipts.applicationId, r.applicationId), eq(deploymentReceipts.revision, r.revision), eq(deploymentReceipts.agentId, r.agentId)));
}

export interface AgentDistribution {
  agentId: string;
  instanceId: string;
  agentStatus: "live" | "stale" | "offline";
  status: "distributed" | "received" | "active" | "enforcement-verified" | "rejected" | "pending";
  reason: string | null;
  at: number | null;
}

export interface Distribution {
  state: DistributionState;
  liveAgents: number;
  distributed: number;
  received: number;
  active: number;
  verified: number;
  rejected: number;
}

export const agentStatus = (ctx: Ctx, lastSeenAt: number): "live" | "stale" | "offline" => {
  const age = ctx.now() - lastSeenAt;
  return age <= ctx.config.agentLiveMs ? "live" : age <= ctx.config.agentStaleMs ? "stale" : "offline";
};

export async function distributionOf(ctx: Ctx, q: Queryable, tenantId: string, applicationId: string, revision: number): Promise<{ summary: Distribution; agents: AgentDistribution[] }> {
  const agentRows = await q.select().from(agents).where(and(eq(agents.tenantId, tenantId), eq(agents.applicationId, applicationId)));
  const receipts = await q.select().from(deploymentReceipts).where(and(eq(deploymentReceipts.tenantId, tenantId), eq(deploymentReceipts.applicationId, applicationId), eq(deploymentReceipts.revision, revision)));
  const byAgent = new Map(receipts.map((r) => [r.agentId, r]));
  const list: AgentDistribution[] = agentRows.map((a) => {
    const receipt = byAgent.get(a.id);
    let status = (receipt?.status ?? "pending") as AgentDistribution["status"];
    // An agent already running a later revision necessarily activated a superset of this desired state.
    if (a.activeBundleRevision > revision && (RANK[status] ?? 0) < 3) status = "active";
    if (a.activeBundleRevision === revision && (RANK[status] ?? 0) < 3 && status !== "rejected") status = "active";
    return { agentId: a.id, instanceId: a.instanceId, agentStatus: agentStatus(ctx, a.lastSeenAt), status, reason: receipt?.reason ?? null, at: receipt?.at ?? null };
  });
  const live = list.filter((a) => a.agentStatus === "live");
  const pool = live.length > 0 ? live : list;
  const at = (min: number) => pool.filter((a) => a.status !== "rejected" && (RANK[a.status] ?? 0) >= min).length;
  const summary: Distribution = {
    liveAgents: live.length,
    distributed: at(1),
    received: at(2),
    active: at(3),
    verified: at(4),
    rejected: pool.filter((a) => a.status === "rejected").length,
    state: "approved",
  };
  const n = pool.length;
  if (n > 0) {
    if (summary.verified === n) summary.state = "enforcement-verified";
    else if (summary.active === n) summary.state = "active";
    else if (summary.active > 0) summary.state = "propagation-incomplete";
    else if (summary.received === n) summary.state = "received";
    else if (summary.distributed > 0 || summary.rejected > 0) summary.state = "distributed";
  }
  return { summary, agents: list };
}
