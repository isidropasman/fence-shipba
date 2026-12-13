import type { Queryable } from "@fence/db";
import { newId } from "@fence/db";
import { approvals, externalDeployments, integrations, policies } from "@fence/db/schema";
import { CloudflareEnforcer } from "@fence/enforcer-cloudflare";
import type { DeploymentReceipt, PolicyDeploymentStatus, RollbackReceipt, SecurityEnforcer, SecurityPolicy, ValidationResult } from "@fence/enforcer-sdk";
import { VercelEnforcer } from "@fence/enforcer-vercel";
import type { Policy } from "@fence/policy-schema";
import { type AuditEvent, ok } from "@fence/shared-types";
import { and, eq, inArray } from "drizzle-orm";
import { z } from "zod";
import { type Actor, audit, type Ctx, fail, lockApp, type R } from "../core";
import { authorize } from "./authority";
import { toBundled } from "./bundles";
import { actionHash, createApproval, policyOf } from "./policies";
import { containAtEdge } from "./quarantines";

export const EXTERNAL_PROVIDERS = ["vercel", "cloudflare"] as const;
export type ExternalProvider = (typeof EXTERNAL_PROVIDERS)[number];
export const isExternalProvider = (provider: string): provider is ExternalProvider => EXTERNAL_PROVIDERS.some((p) => p === provider);

/**
 * `unsupported` / `invalid`: the provider cannot express the policy exactly, so nothing was deployed.
 * `pending-approval` → `approved` | `rejected`: authority for apply-external-waf-policies is ask-first.
 * `cancelled`: the policy stopped enforcing before anything was deployed.
 */
export type ExternalStatus =
  | "active"
  | "pending"
  | "unsupported"
  | "invalid"
  | "failed"
  | "pending-approval"
  | "approved"
  | "rejected"
  | "forbidden"
  | "cancelled"
  | "rolled-back"
  | "rollback-failed"
  | "drifted"
  | "absent"
  | "unknown";

/** Statuses where a rule may exist at the provider, or a deployment is still on its way. */
const LIVE: ReadonlySet<string> = new Set<ExternalStatus>(["active", "pending", "failed", "pending-approval", "approved", "rollback-failed", "drifted", "absent", "unknown"]);
const AWAITING_DECISION: ReadonlySet<string> = new Set<ExternalStatus>(["pending-approval", "approved"]);
const REDEPLOYABLE: ReadonlySet<string> = new Set<ExternalStatus>(["approved", "rolled-back", "cancelled"]);
const OBSERVABLE: ReadonlySet<string> = new Set<ExternalStatus>(["active", "pending", "drifted", "absent", "unknown"]);

export interface ExternalState {
  provider: ExternalProvider;
  status: ExternalStatus;
  resourceId: string | null;
  revision: number;
  at: number;
  reasons?: string[];
  approvalId?: string;
}

type Row = typeof externalDeployments.$inferSelect;
type ExternalEnforcer = SecurityEnforcer & { reconcile(policy: SecurityPolicy): Promise<PolicyDeploymentStatus> };
interface Connected {
  provider: ExternalProvider;
  enforcer: ExternalEnforcer;
}

const stateOf = (r: Row): ExternalState => ({
  provider: r.provider as ExternalProvider,
  status: r.status as ExternalStatus,
  resourceId: r.resourceId,
  revision: r.revision,
  at: r.at,
  ...(r.reasons.length > 0 ? { reasons: r.reasons } : {}),
  ...(r.approvalId ? { approvalId: r.approvalId } : {}),
});

const Common = { token: z.string().min(1).max(4000), applicationId: z.string().min(1).max(128).optional() };
const CONFIG = {
  vercel: z.object({ ...Common, projectId: z.string().min(1).max(200), teamId: z.string().min(1).max(200).optional() }).strict(),
  // `hostnames`: comma-separated host names every rule is confined to, for a zone that also serves other applications.
  cloudflare: z.object({ ...Common, zoneId: z.string().min(1).max(200), hostnames: z.string().min(1).max(2000).optional() }).strict(),
} as const;

/** Connect-time validation. `applicationId` binds the firewall to one application; without it every application of the tenant uses it. */
export function parseExternalConfig(provider: ExternalProvider, config: Record<string, string>): R<Record<string, string>> {
  const parsed = CONFIG[provider].safeParse(config);
  if (!parsed.success) return fail(400, "validation_failed", `invalid ${provider} configuration`, parsed.error.issues.map((i) => ({ path: i.path.join("."), message: i.message, code: i.code })));
  return ok(Object.fromEntries(Object.entries(parsed.data).filter((e): e is [string, string] => typeof e[1] === "string")));
}

function build(ctx: Ctx, provider: ExternalProvider, config: Record<string, string>): ExternalEnforcer | null {
  if (provider === "vercel") {
    const c = CONFIG.vercel.safeParse(config);
    return c.success ? new VercelEnforcer({ token: c.data.token, projectId: c.data.projectId, teamId: c.data.teamId, fetch: ctx.externalFetch }) : null;
  }
  const c = CONFIG.cloudflare.safeParse(config);
  return c.success ? new CloudflareEnforcer({ token: c.data.token, zoneId: c.data.zoneId, fetch: ctx.externalFetch, ...(c.data.hostnames ? { hostnames: c.data.hostnames.split(",").map((h) => h.trim()).filter(Boolean) } : {}) }) : null;
}

async function connectedRows(q: Queryable, tenantId: string) {
  return q.select().from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.connected, true), inArray(integrations.provider, [...EXTERNAL_PROVIDERS])));
}

async function connectedEnforcers(ctx: Ctx, tenantId: string, applicationId: string): Promise<Connected[]> {
  const out: Connected[] = [];
  for (const row of await connectedRows(ctx.db, tenantId)) {
    if (!isExternalProvider(row.provider)) continue;
    if (row.config.applicationId && row.config.applicationId !== applicationId) continue;
    const enforcer = build(ctx, row.provider, row.config);
    if (enforcer) out.push({ provider: row.provider, enforcer });
  }
  return out;
}

/** Provider errors reach the API and the audit log, so only the shapes the enforcers themselves produce are passed on. */
const providerError = (e: unknown): string => (e instanceof Error && /^(Vercel|Cloudflare) HTTP \d{3}$|^Ownership conflict$/.test(e.message) ? e.message : "provider unavailable or invalid response");

const within = async <T>(work: Promise<T>, ms: number, onTimeout: T): Promise<T> => {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<T>((resolve) => {
    timer = setTimeout(() => resolve(onTimeout), ms);
  });
  try {
    return await Promise.race([work, timeout]);
  } finally {
    clearTimeout(timer);
  }
};

export interface ExternalIntegrationStatus {
  connected: boolean;
  applicationId?: string | null;
  capabilities?: { fields: readonly string[]; actions: readonly string[]; limitations: readonly string[]; permissions: readonly string[]; ruleLimit: number | null; propagation: string; rollback: boolean };
  error?: string;
}

/** Live capability discovery for `GET /v1/integrations`. Credentials never leave this module. */
/** Connect-time check: the token must at least read the firewall Fence writes to, otherwise nothing is stored. */
export async function probeExternalConfig(ctx: Ctx, provider: ExternalProvider, config: Record<string, string>): Promise<R<{ detail: string }>> {
  const enforcer = build(ctx, provider, config);
  if (!enforcer) return fail(400, "validation_failed", `invalid ${provider} configuration`);
  const read = provider === "cloudflare" ? "rulesets:read" : "firewall:read";
  const caps = await within(enforcer.capabilities().then((c) => c, () => null), ctx.config.externalSyncWaitMs, null);
  if (!caps) return fail(400, "validation_failed", `${provider} did not answer the capability check; try again`);
  if (!caps.permissions.includes(read)) {
    const hint = provider === "cloudflare" ? "check the API token, the Zone ID and that the zone has a custom firewall ruleset" : "check the access token, the Project ID and the Team ID";
    return fail(400, "validation_failed", `${provider} rejected the credentials: could not read the firewall (${hint})`);
  }
  // A fresh enforcer only learns write access from its first mutation, so connect can vouch for read alone.
  return ok({ detail: "read access verified; write is checked on the first rule deploy" });
}

export async function describeExternalIntegrations(ctx: Ctx, tenantId: string): Promise<Record<ExternalProvider, ExternalIntegrationStatus>> {
  const out: Record<ExternalProvider, ExternalIntegrationStatus> = { vercel: { connected: false }, cloudflare: { connected: false } };
  await Promise.all(
    (await connectedRows(ctx.db, tenantId)).map(async (row) => {
      if (!isExternalProvider(row.provider)) return;
      const enforcer = build(ctx, row.provider, row.config);
      const base = { connected: true, applicationId: row.config.applicationId ?? null };
      if (!enforcer) {
        out[row.provider] = { ...base, error: "stored configuration is incomplete; connect the integration again" };
        return;
      }
      const result = await within(
        enforcer.capabilities().then(
          (c) => ({ capabilities: { fields: c.fields, actions: c.actions, limitations: c.limitations, permissions: c.permissions, ruleLimit: c.ruleLimit, propagation: c.propagation, rollback: c.rollback } }),
          (e: unknown) => ({ error: providerError(e) }),
        ),
        ctx.config.externalSyncWaitMs,
        { error: "provider did not answer in time" },
      );
      out[row.provider] = { ...base, ...result };
    }),
  );
  return out;
}

export async function externalStates(q: Queryable, tenantId: string, policyIds: readonly string[]): Promise<Map<string, ExternalState[]>> {
  const out = new Map<string, ExternalState[]>();
  if (policyIds.length === 0) return out;
  const rows = await q.select().from(externalDeployments).where(and(eq(externalDeployments.tenantId, tenantId), inArray(externalDeployments.policyId, [...policyIds]))).orderBy(externalDeployments.provider);
  for (const r of rows) out.set(r.policyId, [...(out.get(r.policyId) ?? []), stateOf(r)]);
  return out;
}

export const externalOf = async (q: Queryable, tenantId: string, policyId: string): Promise<ExternalState[]> => (await externalStates(q, tenantId, [policyId])).get(policyId) ?? [];

/** An approval for the edge is bound to the same content as the local one but can never stand in for it. */
export const externalHash = (policy: Policy): string => `external:${actionHash(policy)}`;

interface Target {
  id: string;
  tenantId: string;
  applicationId: string;
  revision: number;
}
interface Trail {
  actor: Actor;
  action: string;
  outcome?: AuditEvent["outcome"];
  requestId?: string | null;
}

async function record(ctx: Ctx, q: Queryable, target: Target, provider: ExternalProvider, patch: { status: ExternalStatus; resourceId?: string | null; reasons?: string[]; approvalId?: string | null }, trail: Trail): Promise<void> {
  const at = ctx.now();
  const reasons = (patch.reasons ?? []).map((r) => r.slice(0, 500)).slice(0, 20);
  const set = { status: patch.status, revision: target.revision, reasons, at, ...(patch.resourceId !== undefined ? { resourceId: patch.resourceId } : {}), ...(patch.approvalId !== undefined ? { approvalId: patch.approvalId } : {}) };
  await q
    .insert(externalDeployments)
    .values({ id: newId("xdp"), tenantId: target.tenantId, applicationId: target.applicationId, policyId: target.id, provider, resourceId: null, approvalId: null, ...set })
    .onConflictDoUpdate({ target: [externalDeployments.policyId, externalDeployments.provider], set });
  await audit(ctx, q, { tenantId: target.tenantId, actor: trail.actor, action: trail.action, resourceType: "policy", resourceId: target.id, applicationId: target.applicationId, requestId: trail.requestId, outcome: trail.outcome ?? "success", detail: { provider, status: patch.status, revision: target.revision, resourceId: patch.resourceId ?? null, reasons } });
  ctx.events.publish({ type: "policy.external", tenantId: target.tenantId, applicationId: target.applicationId, data: { policyId: target.id, provider, status: patch.status, revision: target.revision, resourceId: patch.resourceId ?? null, reasons } });
}

async function deploy(ctx: Ctx, policy: Policy, c: Connected, actor: Actor, requestId?: string | null): Promise<void> {
  const receipt = await c.enforcer.deployPolicy(toBundled(policy)).catch((e: unknown): DeploymentReceipt => ({ ok: false, error: providerError(e) }));
  if (!receipt.ok) {
    await record(ctx, ctx.db, policy, c.provider, { status: "failed", reasons: [receipt.error] }, { actor, action: "external.deploy", outcome: "failed", requestId });
    return;
  }
  await record(ctx, ctx.db, policy, c.provider, { status: receipt.status, resourceId: receipt.resourceId, approvalId: null }, { actor, action: "external.deploy", requestId });
  if (receipt.status === "active") await edgeContainment(ctx, policy, actor);
}

async function edgeContainment(ctx: Ctx, policy: Policy, actor: Actor): Promise<void> {
  if (policy.category !== "endpoint-quarantine") return;
  await ctx.db.transaction(async (tx) => {
    if (await lockApp(tx, policy.tenantId, policy.applicationId)) await containAtEdge(ctx, tx, policy.tenantId, policy.applicationId, policy.id, actor);
  });
}

async function withdraw(ctx: Ctx, row: Row, enforcer: ExternalEnforcer | undefined, actor: Actor, requestId?: string | null): Promise<void> {
  const target: Target = { id: row.policyId, tenantId: row.tenantId, applicationId: row.applicationId, revision: row.revision };
  const provider = row.provider as ExternalProvider;
  if (AWAITING_DECISION.has(row.status)) {
    if (row.approvalId) await ctx.db.update(approvals).set({ status: "expired" }).where(and(eq(approvals.id, row.approvalId), eq(approvals.tenantId, row.tenantId), eq(approvals.status, "pending")));
    await record(ctx, ctx.db, target, provider, { status: "cancelled", reasons: ["policy stopped enforcing before it was deployed"] }, { actor, action: "external.cancel", requestId });
    return;
  }
  if (!enforcer) {
    // Recorded once: without credentials the rule cannot be removed, and repeating the entry on every change adds nothing.
    if (row.status !== "rollback-failed") await record(ctx, ctx.db, target, provider, { status: "rollback-failed", reasons: [`${provider} is not connected for this application; a rule may still exist at the provider`] }, { actor, action: "external.rollback", outcome: "failed", requestId });
    return;
  }
  const receipt = await enforcer.rollbackPolicy(row.policyId).catch((e: unknown): RollbackReceipt => ({ ok: false, error: providerError(e) }));
  if (receipt.ok) await record(ctx, ctx.db, target, provider, { status: "rolled-back" }, { actor, action: "external.rollback", requestId });
  else await record(ctx, ctx.db, target, provider, { status: "rollback-failed", reasons: [receipt.error] }, { actor, action: "external.rollback", outcome: "failed", requestId });
}

/** Translation check, then authority, then deployment. A policy the provider cannot express exactly is recorded, never approximated. */
async function place(ctx: Ctx, policy: Policy, todo: Connected[], existing: Row[], actor: Actor, requestId?: string | null): Promise<void> {
  const bundled = toBundled(policy);
  const approved: Connected[] = [];
  const undecided: Connected[] = [];
  for (const c of todo) {
    const row = existing.find((r) => r.policyId === policy.id && r.provider === c.provider);
    const validation = await c.enforcer.validatePolicy(bundled).catch((e: unknown): ValidationResult => ({ status: "invalid", reasons: [providerError(e)] }));
    if (validation.status !== "supported") {
      await record(ctx, ctx.db, policy, c.provider, { status: validation.status, reasons: ["not representable at the edge", ...validation.reasons], resourceId: null }, { actor, action: "external.unsupported", outcome: "denied", requestId });
      continue;
    }
    if (row?.status === "approved" && row.revision === policy.revision) approved.push(c);
    else undecided.push(c);
  }
  if (undecided.length > 0) {
    const decision = await ctx.db.transaction(async (tx) => {
      const auth = await authorize(ctx, tx, { tenantId: policy.tenantId, applicationId: policy.applicationId, action: "apply-external-waf-policies", actor, requestId, context: { confidence: policy.confidence, endpoints: policy.scope.routes?.length ?? 0, sessions: 0 } });
      if (auth.decision === "needs-approval") {
        const providers = undecided.map((c) => c.provider);
        const approval = await createApproval(ctx, tx, { tenantId: policy.tenantId, applicationId: policy.applicationId, kind: "external-deployment", action: "apply-external-waf-policies", resourceType: "policy", resourceId: policy.id, policy, hash: externalHash(policy), summary: `Deploy "${policy.title}" to the ${providers.join(" and ")} firewall`.slice(0, 300), requestedBy: actor });
        for (const provider of providers) await record(ctx, tx, policy, provider, { status: "pending-approval", approvalId: approval.id, resourceId: null }, { actor, action: "external.request-approval", requestId });
      }
      if (auth.decision === "forbidden") for (const c of undecided) await record(ctx, tx, policy, c.provider, { status: "forbidden", reasons: [auth.reason], resourceId: null }, { actor, action: "external.deploy", outcome: "denied", requestId });
      return auth.decision;
    });
    if (decision === "allowed") approved.push(...undecided);
  }
  for (const c of approved) await deploy(ctx, policy, c, actor, requestId);
}

async function syncApplication(ctx: Ctx, tenantId: string, applicationId: string, actor: Actor, requestId?: string | null): Promise<void> {
  const where = and(eq(externalDeployments.tenantId, tenantId), eq(externalDeployments.applicationId, applicationId));
  const rows = await ctx.db.select().from(externalDeployments).where(where);
  const enforcers = await connectedEnforcers(ctx, tenantId, applicationId);
  if (rows.length === 0 && enforcers.length === 0) return;
  const enforcing = (await ctx.db.select({ data: policies.data }).from(policies).where(and(eq(policies.tenantId, tenantId), eq(policies.applicationId, applicationId), eq(policies.status, "ENFORCING")))).map(policyOf);
  const enforcingIds = new Set(enforcing.map((p) => p.id));

  for (const row of rows) {
    if (enforcingIds.has(row.policyId) || !LIVE.has(row.status)) continue;
    await withdraw(ctx, row, enforcers.find((c) => c.provider === row.provider)?.enforcer, actor, requestId);
  }
  for (const policy of enforcing) {
    const todo = enforcers.filter((c) => {
      const row = rows.find((r) => r.policyId === policy.id && r.provider === c.provider);
      return !row || row.revision !== policy.revision || REDEPLOYABLE.has(row.status);
    });
    if (todo.length > 0) await place(ctx, policy, todo, rows, actor, requestId);
  }
}

// One application at a time per process: two interleaved runs would both see "no rule yet" and insert twice.
const chains = new Map<string, Promise<unknown>>();
function serialized<T>(key: string, work: () => Promise<T>): Promise<T> {
  const next = (chains.get(key) ?? Promise.resolve()).then(work, work);
  chains.set(key, next);
  const release = () => {
    if (chains.get(key) === next) chains.delete(key);
  };
  next.then(release, release);
  return next;
}

/**
 * Brings the customer's firewall in line with the policies that are ENFORCING right now. Called after the local
 * transaction committed: the agent bundle is already cut, so nothing here can block or fail the local path. The request
 * waits a bounded time so the response can show the outcome; a slow provider finishes in the background.
 */
export async function afterPolicyChange(ctx: Ctx, tenantId: string, applicationId: string, actor: Actor, requestId?: string | null): Promise<void> {
  const work = serialized(applicationId, () => syncApplication(ctx, tenantId, applicationId, actor, requestId)).catch((e: unknown) => {
    ctx.log.error({ err: e, tenantId, applicationId }, "external enforcement sync failed");
  });
  await within(work, ctx.config.externalSyncWaitMs, undefined);
}

/** Runs inside the approval transaction; the deployment itself happens after commit through `afterPolicyChange`. */
export async function decideExternalApproval(ctx: Ctx, tx: Queryable, policy: Policy, approvalId: string, decision: "approved" | "rejected", actor: Actor, requestId?: string | null): Promise<void> {
  const rows = await tx.select().from(externalDeployments).where(and(eq(externalDeployments.tenantId, policy.tenantId), eq(externalDeployments.approvalId, approvalId), eq(externalDeployments.status, "pending-approval")));
  for (const row of rows) {
    if (!isExternalProvider(row.provider)) continue;
    await record(ctx, tx, policy, row.provider, decision === "approved" ? { status: "approved" } : { status: "rejected", reasons: ["approval rejected"] }, { actor, action: `external.${decision === "approved" ? "approve" : "reject"}`, requestId });
  }
}

/**
 * Asks each provider what is actually deployed and records it; retries a deployment that failed after it was authorized;
 * then runs the normal sync, which also covers a provider connected after the policy started enforcing.
 */
export async function reconcileExternal(ctx: Ctx, policy: Policy, actor: Actor, requestId?: string | null): Promise<ExternalState[]> {
  await serialized(policy.applicationId, async () => {
    const enforcers = await connectedEnforcers(ctx, policy.tenantId, policy.applicationId);
    const rows = await ctx.db.select().from(externalDeployments).where(and(eq(externalDeployments.tenantId, policy.tenantId), eq(externalDeployments.policyId, policy.id)));
    if (policy.status === "ENFORCING") {
      for (const row of rows) {
        const c = enforcers.find((e) => e.provider === row.provider);
        if (!c || row.revision !== policy.revision) continue;
        if (row.status === "failed") await deploy(ctx, policy, c, actor, requestId);
        if (!OBSERVABLE.has(row.status)) continue;
        const seen = await c.enforcer.reconcile(toBundled(policy)).catch((e: unknown): PolicyDeploymentStatus => ({ policyId: policy.id, status: "unknown", error: providerError(e) }));
        await record(ctx, ctx.db, policy, c.provider, { status: seen.status, reasons: seen.error ? [seen.error] : [], ...(seen.resourceId ? { resourceId: seen.resourceId } : {}) }, { actor, action: "external.reconcile", outcome: seen.status === "active" || seen.status === "pending" ? "success" : "failed", requestId });
        if (seen.status === "active") await edgeContainment(ctx, policy, actor);
      }
    }
    await syncApplication(ctx, policy.tenantId, policy.applicationId, actor, requestId);
  }).catch((e: unknown) => {
    ctx.log.error({ err: e, tenantId: policy.tenantId, policyId: policy.id }, "external enforcement reconcile failed");
  });
  return externalOf(ctx.db, policy.tenantId, policy.id);
}
