import { actors, approvals, endpoints, policies, policyBundles, policyVersions, signingKeys } from "@immune/db/schema";
import { POLICY_CATEGORIES, POLICY_STATUSES, type Policy, PolicyProposalSchema, PolicySchema } from "@immune/policy-schema";
import { ok } from "@immune/shared-types";
import { and, desc, eq, isNotNull } from "drizzle-orm";
import type { AnyPgColumn } from "drizzle-orm/pg-core";
import { z } from "zod";
import * as engines from "../adapters/engines";
import { type Actor, appScope, audit, auditDenied, canSeeApp, type Ctx, cursorWhere, fail, getApp, isPlatformOperator, lockApp, notFound, type R, toPage, txResult, type UserPrincipal } from "../core";
import { PageQuerySchema, type RouteFn } from "../http";
import { distributionOf, rotateKey, signedOf } from "../services/bundles";
import { afterPolicyChange, externalOf, externalStates, reconcileExternal } from "../services/external-enforcement";
import { PgIncidentStore } from "../services/incidents";
import { activatePolicy, createDraft, learnFrom, loadPolicy, policyOf, reviseDraft, revokePolicy, rollbackPolicy, runBacktest, submitPolicy, validatePolicy } from "../services/policies";
import { decideApproval, loadQuarantine, viewOf } from "../services/quarantines";
import { learnedConfidence } from "../services/rule-feedback";
import { offerTemplates, promoteToTemplate, reviewTemplate, templateProposal } from "../services/rule-templates";
import { postRuleProposal } from "../services/slack-rules";

const Id = z.object({ id: z.string().max(128) });
// Every other origin is stated by the service that derives the rule (advisory mitigation, baseline, incident, code scan); a request may only claim its own.
const ClientSource = PolicySchema.shape.source.extend({ kind: z.literal("customer") }).strict();
const Reason = z.object({ reason: z.string().max(500).optional() }).default({});
type Tx = Parameters<Parameters<Ctx["db"]["transaction"]>[0]>[0];

export function policyRoutes(route: RouteFn, ctx: Ctx): void {
  /** Loads + locks the policy inside a transaction that already holds the application lock. */
  const withPolicy = async <T>(p: UserPrincipal, id: string, action: string, actor: Actor, fn: (tx: Tx, policy: Policy) => Promise<R<T>>): Promise<R<T>> => {
    let applicationId: string | null = null;
    const result = await txResult<T>(ctx, async (tx) => {
      const peek = await loadPolicy(tx, p.tenantId, id);
      if (!peek || !canSeeApp(p, peek.applicationId)) return notFound("policy");
      applicationId = peek.applicationId;
      if (!(await lockApp(tx, p.tenantId, peek.applicationId))) return notFound("policy");
      const policy = await loadPolicy(tx, p.tenantId, id, true);
      return policy ? fn(tx, policy) : notFound("policy");
    });
    if (!result.ok) await auditDenied(ctx, { tenantId: p.tenantId, actor, action: `policy.${action}`, resourceType: "policy", resourceId: id, applicationId }, result.error);
    else if (applicationId) await afterPolicyChange(ctx, p.tenantId, applicationId, actor);
    return result;
  };
  /** How many requests of the approved baseline window the rule would have matched, split by what is known about them. */
  const shadowImpact = async (policy: Policy) => {
    const bt = await runBacktest(ctx, ctx.db, policy, 30);
    return { available: bt.available, wouldBlockLegitimate: bt.backtest?.confirmedLegitimateMatches ?? null, wouldMatch: bt.backtest?.matchedEvents ?? null, eventsEvaluated: bt.backtest?.eventsEvaluated ?? null, limitations: bt.limitations };
  };
  const proposed = async (policy: Policy) => ({ ...policy, learning: await learnedConfidence(ctx.db, policy.tenantId, policy), shadowImpact: await shadowImpact(policy) });
  const withExternal = async <T extends { policy: Policy }>(tenantId: string, value: T) => ({ ...value, external: await externalOf(ctx.db, tenantId, value.policy.id) });

  route({
    method: "GET", path: "/v1/policies", auth: "user", scope: "read", summary: "List policies",
    query: PageQuerySchema.extend({ applicationId: z.string().optional(), status: z.enum(POLICY_STATUSES).optional(), category: z.enum(POLICY_CATEGORIES).optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, policies.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(policies).where(and(eq(policies.tenantId, p.tenantId), scope.value, query.status ? eq(policies.status, query.status) : undefined, query.category ? eq(policies.category, query.category) : undefined, cursorWhere(policies.createdAt, policies.id, query))).orderBy(desc(policies.createdAt), desc(policies.id)).limit(query.limit + 1);
      const external = await externalStates(ctx.db, p.tenantId, rows.map((r) => r.id));
      return ok({ body: toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), (r) => ({ ...policyOf(r), external: external.get(r.id) ?? [] })) });
    },
  });

  route({
    method: "POST", path: "/v1/policies", auth: "user", scope: "policies:write", summary: "Create a DRAFT policy from a proposal",
    body: z.object({ applicationId: z.string(), proposal: PolicyProposalSchema, source: ClientSource.optional(), supersedes: z.string().max(128).optional(), incidentId: z.string().max(128).optional() }),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      // Both links are acted on later (the superseded policy is retired, the incident collects signals), so they must be this application's own.
      if (body.supersedes && (await loadPolicy(ctx.db, p.tenantId, body.supersedes))?.applicationId !== body.applicationId) return notFound("superseded policy");
      if (body.incidentId && (await new PgIncidentStore(ctx.db).get(p.tenantId, body.incidentId))?.incident.applicationId !== body.applicationId) return notFound("incident");
      const created = await createDraft(ctx, ctx.db, { tenantId: p.tenantId, applicationId: body.applicationId, proposal: body.proposal, source: body.source ?? { kind: "customer", generatedBy: "human" }, supersedes: body.supersedes, incidentId: body.incidentId, origin: "api", actor, requestId });
      return created.ok ? ok({ status: 201, body: await proposed(created.value) }) : created;
    },
  });

  route({
    method: "POST", path: "/v1/policies/exceptions/translate", auth: "user", scope: "policies:write", summary: "Translate a natural-language exception into a DRAFT proposal",
    body: z.object({ applicationId: z.string(), text: z.string().min(1).max(4000) }),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const appWhere = <T extends { tenantId: AnyPgColumn; applicationId: AnyPgColumn }>(t: T) => and(eq(t.tenantId, p.tenantId), eq(t.applicationId, body.applicationId));
      const [policyRows, roleRows, routeRows] = await Promise.all([
        ctx.db.select({ id: policies.id, category: policies.category }).from(policies).where(appWhere(policies)).limit(2000),
        ctx.db.selectDistinct({ role: actors.role }).from(actors).where(and(appWhere(actors), isNotNull(actors.role))).limit(200),
        ctx.db.selectDistinct({ route: endpoints.route }).from(endpoints).where(appWhere(endpoints)).limit(2000),
      ]);
      const translated = engines.translateException(body.text, { policies: policyRows, roles: roleRows.flatMap((r) => (r.role ? [r.role] : [])), routes: routeRows.map((r) => r.route) });
      if (!translated.proposal) return ok({ body: { provider: translated.provider, proposal: null, policy: null, limitations: translated.limitations } });
      const created = await createDraft(ctx, ctx.db, { tenantId: p.tenantId, applicationId: body.applicationId, proposal: translated.proposal, source: { kind: "customer", generatedBy: "deterministic" }, origin: "exception-translate", actor, requestId });
      if (!created.ok) return created;
      return ok({ body: { provider: translated.provider, proposal: translated.proposal, policy: created.value, limitations: translated.limitations } });
    },
  });

  route({ method: "GET", path: "/v1/policies/:id", auth: "user", scope: "read", summary: "Get a policy", params: Id, handler: async ({ p, params }) => {
    const policy = await loadPolicy(ctx.db, p.tenantId, params.id);
    return policy && canSeeApp(p, policy.applicationId) ? ok({ body: { ...policy, external: await externalOf(ctx.db, p.tenantId, policy.id), learning: await learnedConfidence(ctx.db, p.tenantId, policy) } }) : notFound("policy");
  } });

  route({ method: "POST", path: "/v1/policies/:id/external/reconcile", auth: "user", scope: "policies:write", summary: "Compare the customer's firewall with the recorded external deployments and repair", params: Id,
    handler: async ({ p, params, actor, requestId }) => {
      const policy = await loadPolicy(ctx.db, p.tenantId, params.id);
      if (!policy || !canSeeApp(p, policy.applicationId)) return notFound("policy");
      return ok({ body: { policy, external: await reconcileExternal(ctx, policy, actor, requestId) } });
    } });

  route({
    method: "GET", path: "/v1/policies/:id/versions", auth: "user", scope: "read", summary: "Stored versions of a policy", params: Id, query: PageQuerySchema,
    handler: async ({ p, params, query }) => {
      const policy = await loadPolicy(ctx.db, p.tenantId, params.id);
      if (!policy || !canSeeApp(p, policy.applicationId)) return notFound("policy");
      const rows = await ctx.db.select().from(policyVersions).where(and(eq(policyVersions.tenantId, p.tenantId), eq(policyVersions.policyId, params.id))).orderBy(desc(policyVersions.id)).limit(query.limit);
      return ok({ body: { items: rows.map((r) => ({ revision: r.revision, status: r.status, at: r.at, actor: r.actor, policy: policyOf(r) })), nextCursor: null } });
    },
  });

  route({ method: "PATCH", path: "/v1/policies/:id", auth: "user", scope: "policies:write", summary: "Revise a draft (bumps revision)", params: Id, body: z.object({ proposal: PolicyProposalSchema }),
    handler: async ({ p, params, body, actor }) => {
      const r = await withPolicy(p, params.id, "revise", actor, (tx, policy) => reviseDraft(ctx, tx, policy, body.proposal, actor));
      return r.ok ? ok({ body: r.value }) : r;
    } });

  route({ method: "POST", path: "/v1/policies/:id/validate", auth: "user", scope: "policies:write", summary: "Static validation, conflict detection and backtest", params: Id,
    handler: async ({ p, params, actor }) => {
      const r = await withPolicy(p, params.id, "validate", actor, (tx, policy) => validatePolicy(ctx, tx, policy, actor));
      return r.ok ? ok({ body: r.value }) : r;
    } });

  route({ method: "POST", path: "/v1/policies/:id/simulate", auth: "user", scope: "policies:write", summary: "Backtest against stored events (no status change)", params: Id, body: z.object({ windowDays: z.number().int().min(1).max(90).default(30) }).default({}),
    handler: async ({ p, params, body }) => {
      const policy = await loadPolicy(ctx.db, p.tenantId, params.id);
      if (!policy || !canSeeApp(p, policy.applicationId)) return notFound("policy");
      return ok({ body: await runBacktest(ctx, ctx.db, policy, body.windowDays) });
    } });

  route({ method: "POST", path: "/v1/policies/:id/submit", auth: "user", scope: "policies:write", summary: "Submit a validated policy for approval", params: Id, body: z.object({ note: z.string().max(500).optional() }).default({}),
    handler: async ({ p, params, actor, requestId }) => {
      const r = await withPolicy(p, params.id, "submit", actor, (tx, policy) => submitPolicy(ctx, tx, policy, actor, requestId));
      if (r.ok && r.value.approval) await postRuleProposal(ctx, r.value.approval);
      return r.ok ? ok({ body: r.value }) : r;
    } });

  for (const [verb, to] of [["shadow", "SHADOW"], ["enforce", "ENFORCING"]] as const) {
    route({ method: "POST", path: `/v1/policies/:id/${verb}`, auth: "user", scope: "policies:write", summary: `Move an approved policy to ${to}`, params: Id,
      handler: async ({ p, params, actor, requestId }) => {
        const r = await withPolicy(p, params.id, verb, actor, (tx, policy) => activatePolicy(ctx, tx, policy, to, actor, requestId));
        return r.ok ? ok({ body: await withExternal(p.tenantId, r.value) }) : r;
      } });
  }

  route({ method: "POST", path: "/v1/policies/:id/revoke", auth: "user", scope: "policies:write", summary: "Revoke a policy", params: Id, body: Reason,
    handler: async ({ p, params, body, actor, requestId }) => {
      const r = await withPolicy(p, params.id, "revoke", actor, (tx, policy) => revokePolicy(ctx, tx, policy, actor, body.reason, requestId, true));
      return r.ok ? ok({ body: await withExternal(p.tenantId, r.value) }) : r;
    } });

  route({ method: "POST", path: "/v1/policies/:id/rollback", auth: "user", scope: "policies:write", summary: "Step a policy down (ENFORCING → SHADOW → REVOKED)", params: Id, body: Reason,
    handler: async ({ p, params, body, actor, requestId }) => {
      const r = await withPolicy(p, params.id, "rollback", actor, (tx, policy) => rollbackPolicy(ctx, tx, policy, actor, body.reason, requestId));
      return r.ok ? ok({ body: await withExternal(p.tenantId, r.value) }) : r;
    } });

  /* ── learning ── */
  route({ method: "POST", path: "/v1/policies/:id/feedback", auth: "user", scope: "policies:write", summary: "Mark what a rule did as a false positive or a confirmed block", params: Id, body: z.object({ outcome: z.enum(["false_positive", "true_positive"]) }),
    handler: async ({ p, params, body, actor }) => {
      const r = await withPolicy(p, params.id, "feedback", actor, async (tx, policy) => {
        const feedback = await learnFrom(ctx, tx, policy, body.outcome, "operator-mark", actor);
        return ok({ feedback: { ...feedback, outcome: body.outcome }, learning: await learnedConfidence(tx, p.tenantId, policy) });
      });
      return r.ok ? ok({ status: 201, body: r.value }) : r;
    } });

  route({ method: "POST", path: "/v1/policies/:id/promote-template", auth: "user", scope: "policies:write", summary: "Share a proven rule as an anonymous cross-tenant template", params: Id,
    handler: async ({ p, params, actor }) => {
      const r = await withPolicy(p, params.id, "promote-template", actor, async (tx, policy) => {
        const promoted = await promoteToTemplate(ctx, tx, policy, isPlatformOperator(ctx, p));
        if (promoted.ok) await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "policy.promote-template", resourceType: "policy", resourceId: policy.id, applicationId: policy.applicationId, detail: { templateId: promoted.value.template.id, counted: promoted.value.counted } });
        return promoted;
      });
      return r.ok ? ok({ body: r.value }) : r;
    } });

  route({ method: "GET", path: "/v1/rule-templates", auth: "user", scope: "read", summary: "Shared templates that answer an open exposure of this application (proposals only)", query: z.object({ applicationId: z.string() }),
    handler: async ({ p, query }) => {
      const app = await getApp(ctx.db, p, query.applicationId);
      if (!app.ok) return app;
      return ok({ body: { items: await offerTemplates(ctx, p.tenantId, query.applicationId) } });
    } });

  route({ method: "POST", path: "/v1/rule-templates/:id/adopt", auth: "user", scope: "policies:write", summary: "Draft a policy from a shared template (DRAFT only; the normal lifecycle applies)", params: Id, body: z.object({ applicationId: z.string() }),
    handler: async ({ p, params, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const offer = await templateProposal(ctx, p.tenantId, body.applicationId, params.id);
      if (!offer.ok) return offer;
      const created = await createDraft(ctx, ctx.db, { tenantId: p.tenantId, applicationId: body.applicationId, proposal: offer.value.proposal, source: { kind: "global-intelligence", generatedBy: "deterministic", ref: offer.value.template.vulnerabilityId }, provenance: { adoptedFromTemplateId: offer.value.template.id }, origin: "rule-template", actor, requestId });
      return created.ok ? ok({ status: 201, body: { template: offer.value.template, policy: await proposed(created.value) } }) : created;
    } });

  route({ method: "POST", path: "/v1/rule-templates/:id/review", auth: "user", scope: "policies:write", summary: "Platform operator review: lets a promoted template be offered to other tenants", params: Id,
    handler: async ({ p, params, actor, requestId }) => {
      // The catalogue is shared by every tenant: what enters it is not a tenant owner's call.
      if (!isPlatformOperator(ctx, p)) {
        await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "rule-template.review", resourceType: "rule-template", resourceId: params.id, requestId, outcome: "denied", detail: { reason: "not a platform operator" } });
        return fail(403, "forbidden", "reviewing a shared template is a platform operator action");
      }
      const reviewed = await txResult(ctx, (tx) => reviewTemplate(ctx, tx, params.id));
      if (!reviewed.ok) return reviewed;
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "rule-template.review", resourceType: "rule-template", resourceId: params.id, requestId });
      return ok({ body: { template: reviewed.value } });
    } });

  /* ── bundles ── */
  const summary = async (row: typeof policyBundles.$inferSelect) => {
    const d = await distributionOf(ctx, ctx.db, row.tenantId, row.applicationId, row.revision);
    return { base: { applicationId: row.applicationId, revision: row.revision, issuedAt: row.issuedAt, expiresAt: row.expiresAt, keyId: row.keyId, alg: row.alg, policyCount: row.policyIds.length, policyIds: row.policyIds, protectionPaused: row.protectionPaused, baselineId: row.baselineId, reason: row.reason, distribution: d.summary }, agents: d.agents };
  };

  route({ method: "GET", path: "/v1/policy-bundles/keys", auth: "user", scope: "read", summary: "Bundle signing keys (public parts)", handler: async () => {
    const rows = await ctx.db.select().from(signingKeys).orderBy(desc(signingKeys.createdAt));
    return ok({ body: { keys: rows.map((k) => ({ keyId: k.keyId, alg: k.alg, publicKeyPem: k.publicKeyPem, status: k.status, createdAt: k.createdAt })) } });
  } });

  route({ method: "POST", path: "/v1/policy-bundles/keys/rotate", auth: "user", scope: "authority:write", summary: "Two-step signing key rotation", handler: async ({ p, actor, requestId }) => {
    // Signing keys are shared by every tenant: a tenant's own owner must not be able to rotate them.
    if (!isPlatformOperator(ctx, p)) {
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "signing-key.rotate", resourceType: "signing-key", resourceId: "active", requestId, outcome: "denied", detail: { reason: "not a platform operator" } });
      return fail(403, "forbidden", "signing key rotation is a platform operator action");
    }
    const out = await ctx.db.transaction(async (tx) => {
      const r = await rotateKey(tx, ctx.now());
      await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "signing-key.rotate", resourceType: "signing-key", resourceId: r.published, requestId, detail: r });
      return r;
    });
    return ok({ body: out });
  } });

  route({
    method: "GET", path: "/v1/policy-bundles", auth: "user", scope: "read", summary: "Bundle history with distribution state", query: PageQuerySchema.extend({ applicationId: z.string() }),
    handler: async ({ p, query }) => {
      const app = await getApp(ctx.db, p, query.applicationId);
      if (!app.ok) return app;
      const rows = await ctx.db.select().from(policyBundles).where(and(eq(policyBundles.tenantId, p.tenantId), eq(policyBundles.applicationId, query.applicationId), cursorWhere(policyBundles.revision, policyBundles.id, query))).orderBy(desc(policyBundles.revision), desc(policyBundles.id)).limit(query.limit + 1);
      const page = toPage(rows, query, (r) => ({ k: r.revision, id: r.id }), (r) => r);
      return ok({ body: { items: await Promise.all(page.items.map(async (r) => (await summary(r)).base)), nextCursor: page.nextCursor } });
    },
  });

  route({
    method: "GET", path: "/v1/policy-bundles/:revision", auth: "user", scope: "read", summary: "One bundle revision with per-agent distribution", params: z.object({ revision: z.coerce.number().int().min(1) }), query: z.object({ applicationId: z.string() }),
    handler: async ({ p, params, query }) => {
      const app = await getApp(ctx.db, p, query.applicationId);
      if (!app.ok) return app;
      const [row] = await ctx.db.select().from(policyBundles).where(and(eq(policyBundles.tenantId, p.tenantId), eq(policyBundles.applicationId, query.applicationId), eq(policyBundles.revision, params.revision))).limit(1);
      if (!row) return notFound("bundle");
      const s = await summary(row);
      return ok({ body: { ...s.base, agents: s.agents, signed: signedOf(row) } });
    },
  });

  /* ── approvals ── */
  route({
    method: "GET", path: "/v1/approvals", auth: "user", scope: "read", summary: "Approval queue", query: PageQuerySchema.extend({ applicationId: z.string().optional(), status: z.enum(["pending", "approved", "rejected", "expired"]).optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, approvals.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(approvals).where(and(eq(approvals.tenantId, p.tenantId), scope.value, query.status ? eq(approvals.status, query.status) : undefined, cursorWhere(approvals.createdAt, approvals.id, query))).orderBy(desc(approvals.createdAt), desc(approvals.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), (r) => r) });
    },
  });
  route({ method: "GET", path: "/v1/approvals/:id", auth: "user", scope: "read", summary: "Get an approval", params: Id, handler: async ({ p, params }) => {
    const [row] = await ctx.db.select().from(approvals).where(and(eq(approvals.id, params.id), eq(approvals.tenantId, p.tenantId))).limit(1);
    return row && canSeeApp(p, row.applicationId) ? ok({ body: row }) : notFound("approval");
  } });

  const decide = async (p: UserPrincipal, id: string, decision: "approved" | "rejected", hash: string | null, actor: Parameters<typeof decideApproval>[6], comment: string | undefined, requestId: string) => {
    const [peek] = await ctx.db.select({ applicationId: approvals.applicationId }).from(approvals).where(and(eq(approvals.id, id), eq(approvals.tenantId, p.tenantId))).limit(1);
    if (!peek || !canSeeApp(p, peek.applicationId)) return notFound("approval");
    const done = await txResult(ctx, async (tx) => {
      await lockApp(tx, p.tenantId, peek.applicationId);
      return decideApproval(ctx, tx, p.tenantId, id, decision, hash, actor, comment, requestId);
    });
    if (!done.ok) {
      // The denial itself is evidence (replay / binding mismatch); record it outside the rolled-back transaction.
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: `approval.${decision === "approved" ? "approve" : "reject"}`, resourceType: "approval", resourceId: id, applicationId: peek.applicationId, requestId, outcome: "denied", detail: { code: done.error.code } });
      return done;
    }
    await afterPolicyChange(ctx, p.tenantId, peek.applicationId, actor, requestId);
    // Re-read: an edge deployment confirmed just now may already have moved the quarantine on.
    const fresh = done.value.quarantine ? await loadQuarantine(ctx.db, p.tenantId, done.value.quarantine.id) : null;
    const quarantine = fresh ? await viewOf(ctx, ctx.db, fresh.quarantine, fresh.bundleRevision) : undefined;
    return ok({ body: { approval: done.value.approval, ...(done.value.policy ? { policy: done.value.policy, external: await externalOf(ctx.db, p.tenantId, done.value.policy.id) } : {}), ...(quarantine ? { quarantine } : {}) } });
  };
  route({ method: "POST", path: "/v1/approvals/:id/approve", auth: "user", scope: "approvals:write", summary: "Approve (bound to policy id + revision + action hash, single use)", params: Id, body: z.object({ actionHash: z.string().max(200), comment: z.string().max(1000).optional() }),
    handler: ({ p, params, body, actor, requestId }) => decide(p, params.id, "approved", body.actionHash, actor, body.comment, requestId) });
  route({ method: "POST", path: "/v1/approvals/:id/reject", auth: "user", scope: "approvals:write", summary: "Reject an approval", params: Id, body: Reason,
    handler: ({ p, params, body, actor, requestId }) => decide(p, params.id, "rejected", null, actor, body.reason, requestId) });
}
