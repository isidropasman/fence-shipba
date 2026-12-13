import { newId } from "@immune/db";
import { baselineRevisions, baselines, behavioralEvents, behaviorImports, exposures, organizations, quarantines, sessions, vulnerabilities, workflowModels } from "@immune/db/schema";
import { BehaviorProfileSchema, RISK_LEVELS } from "@immune/policy-schema";
import { type BehavioralEvent, type Exposure, ok } from "@immune/shared-types";
import { and, desc, eq, gt, ilike, inArray, isNotNull, or, sql } from "drizzle-orm";
import { z } from "zod";
import * as engines from "../adapters/engines";
import { appScope, audit, canSeeApp, type Ctx, cursorWhere, fail, getApp, isPlatformOperator, lockApp, notFound, toPage, type UserPrincipal } from "../core";
import { PageQuerySchema, type RouteFn } from "../http";
import { cutBundle } from "../services/bundles";
import { createDraft, learnFrom, loadPolicy, recentEvents } from "../services/policies";
import { affectedBy, auditIngest, exposureOf, ingestAdvisories, matchTenantExposures, mitigationContext, vulnOf } from "../services/vulnerabilities";

const Id = z.object({ id: z.string().max(128) });
const engineDown = (e: engines.EngineError) => fail(503, "unavailable", `engine ${e.engine} ${e.code === "engine-unavailable" ? "is not available" : "failed"}`, e);
type BaselineRow = typeof baselineRevisions.$inferSelect;
const baselineDto = (r: BaselineRow) => ({ id: r.id, tenantId: r.tenantId, applicationId: r.applicationId, revision: r.revision, status: r.status, eventCount: r.eventCount, sessionCount: r.sessionCount, windowStart: r.windowStart, windowEnd: r.windowEnd, excluded: r.excluded, profile: r.profile, createdAt: r.createdAt, promotedAt: r.promotedAt, promotedBy: r.promotedBy });

export function intelRoutes(route: RouteFn, ctx: Ctx): void {
  /* ── vulnerabilities / exposures ── */
  route({
    method: "GET", path: "/v1/vulnerabilities", auth: "user", scope: "read", summary: "Vulnerability catalogue", query: PageQuerySchema.extend({ q: z.string().max(100).optional(), knownExploited: z.enum(["true", "false"]).optional() }),
    handler: async ({ query }) => {
      const rows = await ctx.db.select().from(vulnerabilities).where(and(query.q ? or(ilike(vulnerabilities.id, `%${query.q.replace(/[%_\\]/g, "\\$&")}%`), sql`${vulnerabilities.aliases}::text ilike ${`%${query.q.replace(/[%_\\]/g, "\\$&")}%`}`) : undefined, query.knownExploited ? eq(vulnerabilities.knownExploited, query.knownExploited === "true") : undefined, cursorWhere(vulnerabilities.updatedAt, vulnerabilities.id, query))).orderBy(desc(vulnerabilities.updatedAt), desc(vulnerabilities.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.updatedAt, id: r.id }), vulnOf) });
    },
  });
  route({ method: "GET", path: "/v1/vulnerabilities/:id", auth: "user", scope: "read", summary: "One vulnerability with the caller's exposures", params: Id, handler: async ({ p, params }) => {
    const [row] = await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, params.id)).limit(1);
    if (!row) return notFound("vulnerability");
    const scope = appScope(p, exposures.applicationId, undefined);
    const exps = await ctx.db.select().from(exposures).where(and(eq(exposures.tenantId, p.tenantId), eq(exposures.vulnerabilityId, params.id), scope.ok ? scope.value : undefined)).limit(200);
    return ok({ body: { ...vulnOf(row), exposures: exps.map(exposureOf) } });
  } });
  route({
    method: "POST", path: "/v1/vulnerabilities/ingest", auth: "user", scope: "integrations:write", summary: "Ingest advisories from a source and match them against stored inventory",
    body: z.object({ source: z.enum(["osv", "ghsa", "nvd", "kev", "epss", "fixture"]), advisories: z.array(z.unknown()).max(2000).optional() }),
    handler: async ({ p, body, actor, requestId }) => {
      // The catalogue is shared by every tenant. A tenant may trigger a pull from a configured source, but advisory
      // content supplied in the request would let it rewrite what every other tenant sees.
      if (body.advisories && !isPlatformOperator(ctx, p)) {
        await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "vulnerability.ingest", resourceType: "vulnerability-source", resourceId: body.source, requestId, outcome: "denied", detail: { reason: "inline advisories require a platform operator", count: body.advisories.length } });
        return fail(403, "forbidden", "inline advisories can only be ingested by a platform operator");
      }
      const result = await ingestAdvisories(ctx, body.source, body.advisories, p.tenantId);
      await auditIngest(ctx, p.tenantId, actor, result, requestId);
      const exposuresCreated = await matchTenantExposures(ctx, p.tenantId);
      return ok({ body: { source: result.source, ingested: result.ingested, updated: result.updated, rejected: result.rejected, exposuresCreated, replayed: result.replayed, engine: result.engine } });
    },
  });
  route({
    method: "GET", path: "/v1/exposures", auth: "user", scope: "read", summary: "Exposure assessments", query: PageQuerySchema.extend({ applicationId: z.string().optional(), status: z.enum(["open", "mitigated", "accepted", "fixed"]).optional(), vulnerabilityId: z.string().optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, exposures.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(exposures).where(and(eq(exposures.tenantId, p.tenantId), scope.value, query.status ? eq(exposures.status, query.status) : undefined, query.vulnerabilityId ? eq(exposures.vulnerabilityId, query.vulnerabilityId) : undefined, cursorWhere(exposures.createdAt, exposures.id, query))).orderBy(desc(exposures.createdAt), desc(exposures.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), exposureOf) });
    },
  });
  const exposureFor = async (p: UserPrincipal, id: string): Promise<Exposure | null> => {
    const [row] = await ctx.db.select().from(exposures).where(and(eq(exposures.id, id), eq(exposures.tenantId, p.tenantId))).limit(1);
    return row && canSeeApp(p, row.applicationId) ? exposureOf(row) : null;
  };
  const saveExposure = (e: Exposure) => ctx.db.update(exposures).set({ status: e.status, data: e, updatedAt: e.updatedAt }).where(eq(exposures.id, e.id));
  route({ method: "GET", path: "/v1/exposures/:id", auth: "user", scope: "read", summary: "Get an exposure", params: Id, handler: async ({ p, params }) => {
    const e = await exposureFor(p, params.id);
    return e ? ok({ body: e }) : notFound("exposure");
  } });
  route({ method: "PATCH", path: "/v1/exposures/:id", auth: "user", scope: "incidents:write", summary: "Set exposure status", params: Id, body: z.object({ status: z.enum(["open", "mitigated", "accepted", "fixed"]) }), handler: async ({ p, params, body, actor, requestId }) => {
    const e = await exposureFor(p, params.id);
    if (!e) return notFound("exposure");
    const next = { ...e, status: body.status, updatedAt: ctx.now() };
    await saveExposure(next);
    // Reopening a mitigated exposure says its mitigation did not hold up: that counts against the rule class.
    const mitigation = e.status === "mitigated" && body.status === "open" && e.proposedPolicyId ? await loadPolicy(ctx.db, p.tenantId, e.proposedPolicyId) : null;
    if (mitigation) await learnFrom(ctx, ctx.db, mitigation, "rollback", "exposure-reopened", actor);
    await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "exposure.status", resourceType: "exposure", resourceId: e.id, applicationId: e.applicationId, requestId, detail: { from: e.status, to: body.status } });
    return ok({ body: next });
  } });
  route({ method: "POST", path: "/v1/exposures/:id/propose-mitigation", auth: "user", scope: "policies:write", summary: "Propose a mitigation as a DRAFT policy (curated knowledge first, AI draft as fallback)", params: Id, handler: async ({ p, params, actor, requestId }) => {
    const e = await exposureFor(p, params.id);
    if (!e) return notFound("exposure");
    const [vulnRow] = await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, e.vulnerabilityId)).limit(1);
    if (!vulnRow) return notFound("vulnerability");
    const context = await mitigationContext(ctx, p.tenantId, e.applicationId);
    const m = engines.classifyMitigation(affectedBy(vulnOf(vulnRow), e.package), context);
    if (!m.ok) return engineDown(m.error);
    let policy = null;
    let cls = m.value.class;
    let limitations = [...m.value.limitations];
    if (m.value.proposal) {
      const created = await createDraft(ctx, ctx.db, { tenantId: p.tenantId, applicationId: e.applicationId, proposal: m.value.proposal, source: { kind: "global-intelligence", generatedBy: "deterministic", ref: e.vulnerabilityId }, provenance: {}, origin: "vulnerability-mitigation", actor, requestId });
      if (!created.ok) return created;
      policy = created.value;
    } else if (m.value.class !== "no-reliable-mitigation") {
      // No reviewed template: the AI path may draft one for the same approval flow. A reviewed "no reliable mitigation"
      // verdict is not second-guessed by the model. Without a provider key this is a no-op and the response keeps the
      // deterministic class and limitations.
      const ai = await engines.proposeAiMitigation(p.tenantId, vulnOf(vulnRow), { package: e.package, installedVersion: e.installedVersion, fixedVersion: e.fixedVersion }, context);
      if (!ai.ok) return engineDown(ai.error);
      if (ai.value.proposal) {
        // The title is ours: advisory text is untrusted, and "Approved by security team" is not a title.
        const proposal = { ...ai.value.proposal, title: `AI mitigation draft for ${e.vulnerabilityId}`.slice(0, 200) };
        const created = await createDraft(ctx, ctx.db, { tenantId: p.tenantId, applicationId: e.applicationId, proposal, source: { kind: "global-intelligence", generatedBy: "llm-proposal", ref: e.vulnerabilityId }, origin: "vulnerability-mitigation-ai", actor, requestId });
        if (!created.ok) return created;
        policy = created.value;
        cls = "partial-mitigation-available";
        limitations = [...limitations, `Draft proposed by ${ai.value.provider}; shadow mode forced, independent approval required.`, ...ai.value.requiredVerification];
      } else {
        limitations = [...limitations, ...ai.value.limitations];
      }
    }
    const next = { ...e, proposedPolicyId: policy?.id ?? e.proposedPolicyId, updatedAt: ctx.now() };
    await saveExposure(next);
    return ok({ body: { exposure: next, class: cls, policy, limitations } });
  } });

  /* ── behavior ── */
  const storeEvents = async (tenantId: string, applicationId: string, events: BehavioralEvent[], importId: string) => {
    const expiresAt = ctx.now() + ctx.config.eventsRetentionDays * 86_400_000;
    for (let i = 0; i < events.length; i += 500) {
      await ctx.db.insert(behavioralEvents).values(events.slice(i, i + 500).map((e) => ({ tenantId, applicationId, ts: e.timestamp, sessionId: e.sessionId ?? null, userId: e.userId ?? null, origin: "import" as const, importId, event: e, expiresAt })));
    }
  };
  route({
    method: "POST", path: "/v1/behavior/import", auth: "user", scope: "integrations:write", summary: "Import historical logs and get an ingestion quality report",
    query: z.object({ applicationId: z.string().optional(), format: z.enum(["json", "ndjson", "csv", "otlp"]).optional() }),
    body: z.union([z.string().max(8_000_000), z.object({ applicationId: z.string(), format: z.enum(["json", "ndjson", "csv", "otlp"]), data: z.union([z.string().max(8_000_000), z.array(z.unknown()).max(100_000), z.record(z.unknown())]) })]),
    handler: async ({ p, query, body, actor, requestId }) => {
      const applicationId = typeof body === "string" ? query.applicationId : body.applicationId;
      const format = typeof body === "string" ? query.format : body.format;
      if (!applicationId || !format) return fail(400, "validation_failed", "applicationId and format are required (JSON body, or query parameters with a raw text body)");
      const app = await getApp(ctx.db, p, applicationId);
      if (!app.ok) return app;
      const [org] = await ctx.db.select({ key: organizations.pseudonymKey }).from(organizations).where(eq(organizations.id, p.tenantId)).limit(1);
      const parsed = await engines.parseEvents(typeof body === "string" ? body : body.data, format, { tenantId: p.tenantId, applicationId, pseudonymKey: org?.key ?? "" });
      if (!parsed.ok) return engineDown(parsed.error);
      const importId = newId("imp");
      await storeEvents(p.tenantId, applicationId, parsed.value.events, importId);
      const rejectedRaw = parsed.value.quality.rejected;
      const rejected = (Array.isArray(rejectedRaw) ? rejectedRaw.length : typeof rejectedRaw === "number" ? rejectedRaw : 0) + parsed.value.invalid;
      await ctx.db.insert(behaviorImports).values({ id: importId, tenantId: p.tenantId, applicationId, format, accepted: parsed.value.events.length, rejected, quality: parsed.value.quality, createdAt: ctx.now() });
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "behavior.import", resourceType: "behavior-import", resourceId: importId, applicationId, requestId, detail: { format, accepted: parsed.value.events.length, rejected } });
      return ok({ status: 201, body: { importId, accepted: parsed.value.events.length, rejected, quality: parsed.value.quality } });
    },
  });
  route({ method: "GET", path: "/v1/behavior/quality", auth: "user", scope: "read", summary: "Ingestion quality of imported and stored events", query: z.object({ applicationId: z.string() }), handler: async ({ p, query }) => {
    const app = await getApp(ctx.db, p, query.applicationId);
    if (!app.ok) return app;
    const imports = await ctx.db.select().from(behaviorImports).where(and(eq(behaviorImports.tenantId, p.tenantId), eq(behaviorImports.applicationId, query.applicationId))).orderBy(desc(behaviorImports.createdAt)).limit(20);
    const [agg] = await ctx.db.select({ n: sql<number>`count(*)::int`, first: sql<number | null>`min(${behavioralEvents.ts})::float8`, last: sql<number | null>`max(${behavioralEvents.ts})::float8` }).from(behavioralEvents).where(and(eq(behavioralEvents.tenantId, p.tenantId), eq(behavioralEvents.applicationId, query.applicationId)));
    return ok({ body: { applicationId: query.applicationId, imports: imports.map((i) => ({ importId: i.id, at: i.createdAt, format: i.format, accepted: i.accepted, rejected: i.rejected, quality: i.quality })), storedEvents: agg?.n ?? 0, firstEventAt: agg?.first ?? null, lastEventAt: agg?.last ?? null } });
  } });
  route({
    method: "GET", path: "/v1/behavior/sessions/anomalies", auth: "user", scope: "read", summary: "Sessions at or above a risk level", query: PageQuerySchema.extend({ applicationId: z.string().optional(), minLevel: z.enum(["low", "elevated", "high"]).default("elevated") }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, sessions.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const levels = RISK_LEVELS.slice(RISK_LEVELS.indexOf(query.minLevel));
      const rows = await ctx.db.select().from(sessions).where(and(eq(sessions.tenantId, p.tenantId), scope.value, inArray(sessions.riskLevel, [...levels]), cursorWhere(sessions.lastSeenAt, sessions.id, query))).orderBy(desc(sessions.lastSeenAt), desc(sessions.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.lastSeenAt, id: r.id }), (r) => ({ sessionId: r.sessionId, applicationId: r.applicationId, userId: r.userId, role: r.role, level: r.riskLevel, score: r.riskScore, signals: r.signals, eventCount: r.eventCount, firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt })) });
    },
  });
  route({ method: "GET", path: "/v1/workflows", auth: "user", scope: "read", summary: "Discovered workflow model", query: z.object({ applicationId: z.string() }), handler: async ({ p, query }) => {
    const app = await getApp(ctx.db, p, query.applicationId);
    if (!app.ok) return app;
    const events = await recentEvents(ctx.db, p.tenantId, query.applicationId, ctx.now() - 30 * 86_400_000);
    const empty = { applicationId: query.applicationId, generatedAt: ctx.now(), eventCount: events.length, model: null };
    if (events.length === 0) return ok({ body: empty });
    const model = await engines.discoverWorkflows(events);
    if (!model.ok) return ok({ body: empty });
    await ctx.db.insert(workflowModels).values({ id: newId("wfm"), tenantId: p.tenantId, applicationId: query.applicationId, eventCount: events.length, model: model.value, generatedAt: ctx.now() });
    // Keep the latest few models only: they are derived data, rebuilt on demand.
    await ctx.db.execute(sql`delete from workflow_models where application_id = ${query.applicationId} and id not in (select id from workflow_models where application_id = ${query.applicationId} order by generated_at desc limit 5)`);
    return ok({ body: { ...empty, model: model.value } });
  } });

  /* ── baselines ── */
  const revisionFor = async (p: UserPrincipal, id: string): Promise<BaselineRow | null> => {
    const [row] = await ctx.db.select().from(baselineRevisions).where(and(eq(baselineRevisions.id, id), eq(baselineRevisions.tenantId, p.tenantId))).limit(1);
    return row && canSeeApp(p, row.applicationId) ? row : null;
  };
  route({
    method: "GET", path: "/v1/baselines", auth: "user", scope: "read", summary: "Baseline revisions", query: PageQuerySchema.extend({ applicationId: z.string().optional(), status: z.enum(["candidate", "approved", "superseded", "rolled-back"]).optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, baselineRevisions.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(baselineRevisions).where(and(eq(baselineRevisions.tenantId, p.tenantId), scope.value, query.status ? eq(baselineRevisions.status, query.status) : undefined, cursorWhere(baselineRevisions.createdAt, baselineRevisions.id, query))).orderBy(desc(baselineRevisions.createdAt), desc(baselineRevisions.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), baselineDto) });
    },
  });
  route({
    method: "POST", path: "/v1/baselines/build", auth: "user", scope: "policies:write", summary: "Build a candidate baseline (never active until promoted)", body: z.object({ applicationId: z.string(), windowDays: z.number().int().min(1).max(90).default(30) }),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const built = await buildCandidate(ctx, p.tenantId, body.applicationId, body.windowDays);
      if (!built.ok) return built.error.code === "no-events" ? fail(409, "conflict", "no behavioral events stored for this application in the window") : engineDown(built.error);
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "baseline.build", resourceType: "baseline", resourceId: built.value.id, applicationId: body.applicationId, requestId, detail: { revision: built.value.revision, events: built.value.eventCount, excluded: built.value.excluded } });
      return ok({ status: 201, body: baselineDto(built.value) });
    },
  });
  route({ method: "POST", path: "/v1/baselines/compare", auth: "user", scope: "read", summary: "Compare two baseline revisions", body: z.object({ baseId: z.string(), candidateId: z.string() }), handler: async ({ p, body }) => {
    const [a, b] = [await revisionFor(p, body.baseId), await revisionFor(p, body.candidateId)];
    if (!a || !b) return notFound("baseline");
    const [pa, pb] = [BehaviorProfileSchema.safeParse(a.profile), BehaviorProfileSchema.safeParse(b.profile)];
    if (!pa.success || !pb.success) return fail(409, "conflict", "stored baseline profile is not readable by this version");
    const report = await engines.compareBaselines(pa.data, pb.data);
    return report.ok ? ok({ body: { baseId: a.id, candidateId: b.id, report: report.value } }) : engineDown(report.error);
  } });
  route({ method: "GET", path: "/v1/baselines/:id", auth: "user", scope: "read", summary: "Get a baseline revision", params: Id, handler: async ({ p, params }) => {
    const row = await revisionFor(p, params.id);
    return row ? ok({ body: baselineDto(row) }) : notFound("baseline");
  } });
  route({ method: "POST", path: "/v1/baselines/:id/promote", auth: "user", scope: "approvals:write", summary: "Approve a candidate baseline; it ships in the next bundle", params: Id, handler: async ({ p, params, actor, requestId }) => {
    const row = await revisionFor(p, params.id);
    if (!row) return notFound("baseline");
    if (row.status !== "candidate") return fail(409, "illegal_transition", `baseline is ${row.status}`, { from: row.status, to: "approved", allowed: [] });
    const now = ctx.now();
    const out = await ctx.db.transaction(async (tx) => {
      await lockApp(tx, p.tenantId, row.applicationId);
      const [pointer] = await tx.select().from(baselines).where(eq(baselines.applicationId, row.applicationId)).limit(1);
      const superseded = pointer?.approvedRevisionId ?? null;
      if (superseded) await tx.update(baselineRevisions).set({ status: "superseded" }).where(eq(baselineRevisions.id, superseded));
      const [approved] = await tx.update(baselineRevisions).set({ status: "approved", promotedAt: now, promotedBy: `${actor.type}:${actor.id}` }).where(eq(baselineRevisions.id, row.id)).returning();
      await tx.update(baselines).set({ approvedRevisionId: row.id, updatedAt: now }).where(eq(baselines.applicationId, row.applicationId));
      await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "baseline.promote", resourceType: "baseline", resourceId: row.id, applicationId: row.applicationId, requestId, detail: { revision: row.revision, superseded } });
      const bundleRevision = await cutBundle(ctx, tx, p.tenantId, row.applicationId, `baseline revision ${row.revision} approved`);
      return { approved, superseded, bundleRevision };
    });
    return out.approved ? ok({ body: { baseline: baselineDto(out.approved), superseded: out.superseded, bundleRevision: out.bundleRevision } }) : notFound("baseline");
  } });
  route({ method: "POST", path: "/v1/baselines/:id/rollback", auth: "user", scope: "approvals:write", summary: "Roll back the approved baseline to the previous approved revision", params: Id, handler: async ({ p, params, actor, requestId }) => {
    const row = await revisionFor(p, params.id);
    if (!row) return notFound("baseline");
    if (row.status !== "approved") return fail(409, "illegal_transition", `only the approved baseline can be rolled back (this one is ${row.status})`, { from: row.status, to: "rolled-back", allowed: [] });
    const now = ctx.now();
    const out = await ctx.db.transaction(async (tx) => {
      await lockApp(tx, p.tenantId, row.applicationId);
      await tx.update(baselineRevisions).set({ status: "rolled-back" }).where(eq(baselineRevisions.id, row.id));
      const [previous] = await tx.select().from(baselineRevisions).where(and(eq(baselineRevisions.tenantId, p.tenantId), eq(baselineRevisions.applicationId, row.applicationId), eq(baselineRevisions.status, "superseded"), isNotNull(baselineRevisions.promotedAt))).orderBy(desc(baselineRevisions.promotedAt)).limit(1);
      const [restored] = previous ? await tx.update(baselineRevisions).set({ status: "approved" }).where(eq(baselineRevisions.id, previous.id)).returning() : [];
      await tx.update(baselines).set({ approvedRevisionId: restored?.id ?? null, updatedAt: now }).where(eq(baselines.applicationId, row.applicationId));
      await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "baseline.rollback", resourceType: "baseline", resourceId: row.id, applicationId: row.applicationId, requestId, detail: { restored: restored?.id ?? null } });
      const bundleRevision = await cutBundle(ctx, tx, p.tenantId, row.applicationId, `baseline revision ${row.revision} rolled back`);
      return { restored, bundleRevision };
    });
    return ok({ body: { baseline: out.restored ? baselineDto(out.restored) : null, rolledBack: row.id, bundleRevision: out.bundleRevision } });
  } });
  route({ method: "POST", path: "/v1/baselines/:id/proposals", auth: "user", scope: "policies:write", summary: "Derive DRAFT policies from a baseline", params: Id, handler: async ({ p, params, actor, requestId }) => {
    const row = await revisionFor(p, params.id);
    if (!row) return notFound("baseline");
    const profile = BehaviorProfileSchema.safeParse(row.profile);
    if (!profile.success) return fail(409, "conflict", "stored baseline profile is not readable by this version");
    const events = await recentEvents(ctx.db, p.tenantId, row.applicationId, row.windowStart - 1);
    const model = await engines.discoverWorkflows(events);
    if (!model.ok) return engineDown(model.error);
    const proposals = await engines.proposePolicies(model.value, profile.data, events);
    if (!proposals.ok) return engineDown(proposals.error);
    const created = [];
    for (const proposal of proposals.value.slice(0, 50)) {
      const draft = await createDraft(ctx, ctx.db, { tenantId: p.tenantId, applicationId: row.applicationId, proposal, source: { kind: "behavioral-learning", generatedBy: "deterministic", ref: row.id }, origin: "baseline-proposal", actor, requestId });
      if (draft.ok) created.push(draft.value);
    }
    return ok({ status: 201, body: { policies: created } });
  } });
}

type BuildError = engines.EngineError | { code: "no-events"; engine: string };

/**
 * Builds a candidate from stored events, leaving out everything SPEC §12 says must not teach the baseline: sessions
 * tied to an incident, quarantined sessions, sessions that reached high risk and requests that were blocked.
 */
export async function buildCandidate(ctx: Ctx, tenantId: string, applicationId: string, windowDays: number): Promise<{ ok: true; value: BaselineRow } | { ok: false; error: BuildError }> {
  const now = ctx.now();
  const windowStart = now - windowDays * 86_400_000;
  const rows = await ctx.db.select({ event: behavioralEvents.event }).from(behavioralEvents).where(and(eq(behavioralEvents.tenantId, tenantId), eq(behavioralEvents.applicationId, applicationId), gt(behavioralEvents.ts, windowStart))).orderBy(behavioralEvents.ts).limit(200_000);
  if (rows.length === 0) return { ok: false, error: { code: "no-events", engine: "storage" } };
  const blockedRequestIds = rows.flatMap((r) => (r.event.blocked === true && typeof r.event.requestId === "string" ? [r.event.requestId] : []));
  const events = await recentEvents(ctx.db, tenantId, applicationId, windowStart, 200_000);
  const flagged = await ctx.db.select({ sessionId: sessions.sessionId, riskLevel: sessions.riskLevel, incidentId: sessions.incidentId, blocked: sessions.blockedCount }).from(sessions).where(and(eq(sessions.tenantId, tenantId), eq(sessions.applicationId, applicationId), sql`(${sessions.riskLevel} = 'high' or ${sessions.incidentId} is not null or ${sessions.blockedCount} > 0)`));
  const incidentRows = await ctx.db.execute<{ session_id: string }>(sql`select distinct jsonb_array_elements_text(data->'affectedSessions') as session_id from incidents where tenant_id = ${tenantId} and application_id = ${applicationId}`);
  const incidentSessionIds = [...new Set([...incidentRows.map((r) => r.session_id), ...flagged.filter((s) => s.incidentId).map((s) => s.sessionId)])];
  const quarantineRows = await ctx.db.select({ data: quarantines.data }).from(quarantines).where(and(eq(quarantines.tenantId, tenantId), eq(quarantines.applicationId, applicationId)));
  const quarantined = [...new Set(quarantineRows.flatMap((q) => { const scope = (q.data as { scope?: { sessionIds?: string[] } }).scope; return scope?.sessionIds ?? []; }))];
  const highRisk = flagged.filter((s) => s.riskLevel === "high").map((s) => s.sessionId);

  const id = newId("bas");
  const revision = await ctx.db.transaction(async (tx) => {
    const [pointer] = await tx.insert(baselines).values({ applicationId, tenantId, lastRevision: 1, updatedAt: now }).onConflictDoUpdate({ target: baselines.applicationId, set: { lastRevision: sql`${baselines.lastRevision} + 1`, updatedAt: now } }).returning();
    return pointer?.lastRevision ?? 1;
  });
  const profile = await engines.buildBaseline(events, { baselineId: id, baselineRevision: revision, generatedAt: now, incidentSessionIds, excludeSessionIds: quarantined, highRiskSessionIds: highRisk, lowQualityRequestIds: blockedRequestIds });
  if (!profile.ok) return profile;
  const sessionCount = new Set(events.flatMap((e) => (e.sessionId ? [e.sessionId] : []))).size;
  const [row] = await ctx.db.insert(baselineRevisions).values({ id, tenantId, applicationId, revision, status: "candidate", eventCount: events.length, sessionCount, windowStart, windowEnd: now, excluded: { incidentSessions: incidentSessionIds.length, quarantinedSessions: quarantined.length, highRiskSessions: highRisk.length, blockedEvents: blockedRequestIds.length }, profile: profile.value, createdAt: now }).returning();
  if (!row) throw new Error("baseline insert returned no row");
  return { ok: true, value: row };
}
