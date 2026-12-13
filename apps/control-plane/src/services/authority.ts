import type { Queryable } from "@immune/db";
import { newId } from "@immune/db";
import { authorityGrants, authorityUses } from "@immune/db/schema";
import { AUTHORITY_ACTIONS, type AuthorityAction, type AuthorityGrant, type AuthorityMode, DEFAULT_AUTHORITY, type Severity } from "@immune/shared-types";
import { and, desc, eq, gt, isNull, sql } from "drizzle-orm";
import { type Actor, audit, type Ctx } from "../core";

export type Limits = AuthorityGrant["limits"];
export type AuthorityDecision = "allowed" | "needs-approval" | "forbidden";

export interface AuthorityContext {
  severity?: Severity;
  confidence?: number;
  endpoints?: number;
  sessions?: number;
  durationSeconds?: number;
}

export interface AuthorityResult {
  decision: AuthorityDecision;
  reason: string;
  mode: AuthorityMode;
  limits: Limits;
  grantId: string | null;
}

/**
 * Ceiling applied to every automatic grant: a grant may tighten these but an omitted limit never means "unlimited".
 */
export const BLAST_RADIUS_DEFAULTS: Required<Pick<Limits, "maxEndpoints" | "maxSessions" | "maxActionsPerHour" | "maxDurationSeconds">> = {
  maxEndpoints: 5,
  maxSessions: 100,
  maxActionsPerHour: 10,
  maxDurationSeconds: 86_400,
};

const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

type GrantRow = typeof authorityGrants.$inferSelect;

export const toGrant = (g: GrantRow): AuthorityGrant => ({
  id: g.id,
  tenantId: g.tenantId,
  applicationId: g.applicationId,
  action: g.action as AuthorityAction,
  mode: g.mode as AuthorityMode,
  limits: g.limits as Limits,
  grantedBy: g.grantedBy,
  createdAt: g.createdAt,
  expiresAt: g.expiresAt,
  lastUsedAt: g.lastUsedAt,
  revokedAt: g.revokedAt,
});

async function liveGrant(q: Queryable, tenantId: string, applicationId: string, action: AuthorityAction, now: number): Promise<GrantRow | null> {
  const [row] = await q
    .select()
    .from(authorityGrants)
    .where(and(eq(authorityGrants.tenantId, tenantId), eq(authorityGrants.applicationId, applicationId), eq(authorityGrants.action, action), isNull(authorityGrants.revokedAt)))
    .orderBy(desc(authorityGrants.createdAt))
    .limit(1);
  if (!row || (row.expiresAt !== null && row.expiresAt <= now)) return null;
  return row;
}

/** Pure decision over already-loaded facts, so it can be tested and reasoned about without a database. */
export function decide(mode: AuthorityMode, limits: Limits, context: AuthorityContext, usesLastHour: number): { decision: AuthorityDecision; reason: string } {
  if (mode === "never") return { decision: "forbidden", reason: "authority mode is never" };
  if (mode === "ask-first") return { decision: "needs-approval", reason: "authority mode is ask-first" };
  const eff = { ...BLAST_RADIUS_DEFAULTS, ...limits };
  const over = (what: string) => ({ decision: "needs-approval" as const, reason: `blast-radius limit exceeded: ${what}` });
  if (eff.minSeverity && (!context.severity || SEVERITY_RANK[context.severity] < SEVERITY_RANK[eff.minSeverity])) return over(`severity below ${eff.minSeverity}`);
  if (eff.minConfidence !== undefined && (context.confidence === undefined || context.confidence < eff.minConfidence)) return over(`confidence below ${eff.minConfidence}`);
  if ((context.endpoints ?? 0) > eff.maxEndpoints) return over(`${context.endpoints} endpoints > ${eff.maxEndpoints}`);
  if ((context.sessions ?? 0) > eff.maxSessions) return over(`${context.sessions} sessions > ${eff.maxSessions}`);
  if ((context.durationSeconds ?? 0) > eff.maxDurationSeconds) return over(`duration ${context.durationSeconds}s > ${eff.maxDurationSeconds}s`);
  if (usesLastHour >= eff.maxActionsPerHour) return over(`${usesLastHour} automatic actions in the last hour >= ${eff.maxActionsPerHour}`);
  return { decision: "allowed", reason: "within automatic authority limits" };
}

export interface AuthorizeInput {
  tenantId: string;
  applicationId: string;
  action: AuthorityAction;
  context?: AuthorityContext;
  actor: Actor;
  requestId?: string | null;
  /** Dry runs do not consume the hourly budget and are not audited. */
  dryRun?: boolean;
}

/** The single authority check. Every consequential action — including emergency containment — goes through here. */
export async function authorize(ctx: Ctx, q: Queryable, input: AuthorizeInput): Promise<AuthorityResult> {
  const now = ctx.now();
  const context = input.context ?? {};
  const grant = await liveGrant(q, input.tenantId, input.applicationId, input.action, now);
  const mode = (grant?.mode as AuthorityMode | undefined) ?? DEFAULT_AUTHORITY[input.action];
  const limits = (grant?.limits as Limits | undefined) ?? {};
  let uses = 0;
  if (mode === "automatic") {
    // Serializes concurrent automatic uses of one (app, action) so the hourly budget cannot be raced past.
    if (!input.dryRun) await q.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${`authority:${input.applicationId}:${input.action}`}))`);
    const [row] = await q
      .select({ n: sql<number>`count(*)::int` })
      .from(authorityUses)
      .where(and(eq(authorityUses.tenantId, input.tenantId), eq(authorityUses.applicationId, input.applicationId), eq(authorityUses.action, input.action), gt(authorityUses.at, now - 3_600_000)));
    uses = row?.n ?? 0;
  }
  const { decision, reason } = decide(mode, limits, context, uses);
  const result: AuthorityResult = { decision, reason, mode, limits: mode === "automatic" ? { ...BLAST_RADIUS_DEFAULTS, ...limits } : limits, grantId: grant?.id ?? null };
  if (input.dryRun) return result;
  if (decision === "allowed") {
    await q.insert(authorityUses).values({ tenantId: input.tenantId, applicationId: input.applicationId, action: input.action, at: now });
    if (grant) await q.update(authorityGrants).set({ lastUsedAt: now }).where(eq(authorityGrants.id, grant.id));
  }
  await audit(ctx, q, {
    tenantId: input.tenantId,
    actor: input.actor,
    action: "authority.authorize",
    resourceType: "authority",
    resourceId: input.action,
    applicationId: input.applicationId,
    requestId: input.requestId,
    outcome: decision === "forbidden" ? "denied" : "success",
    detail: { decision, reason, mode, grantId: result.grantId, context },
  });
  return result;
}

export async function getMatrix(q: Queryable, tenantId: string, applicationId: string, now: number) {
  const matrix: Record<string, { mode: AuthorityMode; limits: Limits; grantId: string | null; source: "default" | "grant"; expiresAt: number | null }> = {};
  for (const action of AUTHORITY_ACTIONS) {
    const grant = await liveGrant(q, tenantId, applicationId, action, now);
    matrix[action] = grant
      ? { mode: grant.mode as AuthorityMode, limits: grant.limits as Limits, grantId: grant.id, source: "grant", expiresAt: grant.expiresAt }
      : { mode: DEFAULT_AUTHORITY[action], limits: {}, grantId: null, source: "default", expiresAt: null };
  }
  return { applicationId, matrix };
}

export async function setGrant(q: Queryable, tenantId: string, applicationId: string, action: AuthorityAction, value: { mode: AuthorityMode; limits?: Limits; expiresAt?: number | null }, grantedBy: string, now: number): Promise<string> {
  await q
    .update(authorityGrants)
    .set({ revokedAt: now })
    .where(and(eq(authorityGrants.tenantId, tenantId), eq(authorityGrants.applicationId, applicationId), eq(authorityGrants.action, action), isNull(authorityGrants.revokedAt)));
  const id = newId("grt");
  await q.insert(authorityGrants).values({ id, tenantId, applicationId, action, mode: value.mode, limits: value.limits ?? {}, grantedBy, createdAt: now, expiresAt: value.expiresAt ?? null });
  return id;
}
