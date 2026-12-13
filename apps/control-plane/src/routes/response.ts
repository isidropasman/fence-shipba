import { newId } from "@immune/db";
import { exposures, quarantines, verificationJobs, verificationResults, vulnerabilities } from "@immune/db/schema";
import { PolicyScopeSchema } from "@immune/policy-schema";
import { INCIDENT_STATES, IncidentStateSchema, ok, QUARANTINE_STATES, type Quarantine, SeveritySchema, VERIFICATION_RESULTS, type VerificationJob, VerificationJobSchema } from "@immune/shared-types";
import { and, desc, eq, inArray } from "drizzle-orm";
import { z } from "zod";
import { type Actor, appScope, audit, auditDenied, canSeeApp, type Ctx, cursorWhere, getApp, lockApp, notFound, type R, toPage, txResult, type UserPrincipal } from "../core";
import { PageQuerySchema, type RouteFn } from "../http";
import { activePolicies } from "../services/bundles";
import { afterPolicyChange } from "../services/external-enforcement";
import { createManual, listIncidents, mutateIncident, PgIncidentStore, timeline, transitionIncident } from "../services/incidents";
import { loadQuarantine, missingItems, quarantineOf, requestQuarantine, requestRestoration, restore, updateChecklist, viewOf } from "../services/quarantines";
import { exposureOf, vulnOf } from "../services/vulnerabilities";

const Id = z.object({ id: z.string().max(128) });
const Endpoint = z.object({ method: z.string().max(16), route: z.string().max(512) });
const jobOf = (row: { data: unknown }): VerificationJob => row.data as VerificationJob;

const QuarantineBody = z.object({
  scope: PolicyScopeSchema,
  reason: z.string().min(1).max(2000),
  operationalImpact: z.string().max(2000).optional(),
  reviewInHours: z.number().min(1).max(24 * 30).default(24),
  owner: z.string().max(200).nullable().optional(),
  severity: SeveritySchema.optional(),
  confidence: z.number().min(0).max(1).optional(),
});

export function responseRoutes(route: RouteFn, ctx: Ctx): void {
  const incidentFor = async (p: UserPrincipal, id: string) => {
    const stored = await new PgIncidentStore(ctx.db).get(p.tenantId, id);
    return stored && canSeeApp(p, stored.incident.applicationId) ? stored.incident : null;
  };

  /* ── incidents ── */
  route({
    method: "GET", path: "/v1/incidents", auth: "user", scope: "read", summary: "List incidents",
    query: PageQuerySchema.extend({ applicationId: z.string().optional(), state: z.enum(INCIDENT_STATES).optional(), severity: SeveritySchema.optional() }),
    handler: async ({ p, query }) => {
      if (query.applicationId && !canSeeApp(p, query.applicationId)) return notFound("application");
      const apps = query.applicationId ? [query.applicationId] : p.applicationIds;
      return ok({ body: await listIncidents(ctx.db, p.tenantId, { applicationIds: apps, states: query.state ? [query.state] : undefined, severities: query.severity ? [query.severity] : undefined }, query) });
    },
  });

  route({
    method: "POST", path: "/v1/incidents", auth: "user", scope: "incidents:write", summary: "Open an incident manually",
    body: z.object({ applicationId: z.string(), title: z.string().min(1).max(200), severity: SeveritySchema, potentialImpact: z.string().max(2000).default("Not assessed yet."), affectedEndpoints: z.array(Endpoint).max(50).default([]), affectedSessions: z.array(z.string().max(128)).max(50).default([]), vulnerabilityId: z.string().max(128).optional() }),
    handler: async ({ p, body, actor }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      return ok({ status: 201, body: await createManual(ctx, ctx.db, { tenantId: p.tenantId, ...body }, actor) });
    },
  });

  route({ method: "GET", path: "/v1/incidents/:id", auth: "user", scope: "read", summary: "Get an incident", params: Id, handler: async ({ p, params }) => {
    const incident = await incidentFor(p, params.id);
    return incident ? ok({ body: incident }) : notFound("incident");
  } });

  route({ method: "GET", path: "/v1/incidents/:id/timeline", auth: "user", scope: "read", summary: "Incident timeline (oldest first)", params: Id, query: PageQuerySchema, handler: async ({ p, params }) => {
    if (!(await incidentFor(p, params.id))) return notFound("incident");
    return ok({ body: { items: await new PgIncidentStore(ctx.db).listTimeline(p.tenantId, params.id), nextCursor: null } });
  } });

  route({ method: "POST", path: "/v1/incidents/:id/transition", auth: "user", scope: "incidents:write", summary: "Move an incident through its state machine", params: Id, body: z.object({ to: IncidentStateSchema, note: z.string().max(1000).optional() }),
    handler: async ({ p, params, body, actor, requestId }) => {
      if (!(await incidentFor(p, params.id))) return notFound("incident");
      const r = await transitionIncident(ctx, ctx.db, p.tenantId, params.id, body.to, actor, body.note, requestId);
      return r.ok ? ok({ body: r.value }) : r;
    } });

  route({ method: "POST", path: "/v1/incidents/:id/notes", auth: "user", scope: "incidents:write", summary: "Add a note to the timeline", params: Id, body: z.object({ summary: z.string().min(1).max(2000), data: z.record(z.unknown()).optional() }),
    handler: async ({ p, params, body, actor }) => {
      if (!(await incidentFor(p, params.id))) return notFound("incident");
      return ok({ status: 201, body: await timeline(ctx, ctx.db, p.tenantId, params.id, "note", actor, body.summary, body.data) });
    } });

  route({ method: "POST", path: "/v1/incidents/:id/assign", auth: "user", scope: "incidents:write", summary: "Assign an owner", params: Id, body: z.object({ owner: z.string().max(200).nullable() }),
    handler: async ({ p, params, body, actor, requestId }) => {
      if (!(await incidentFor(p, params.id))) return notFound("incident");
      const r = await mutateIncident(ctx, ctx.db, p.tenantId, params.id, (i) => ok({ ...i, assignedOwner: body.owner }));
      if (!r.ok) return r;
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "incident.assign", resourceType: "incident", resourceId: params.id, applicationId: r.value.applicationId, requestId, detail: { owner: body.owner } });
      return ok({ body: r.value });
    } });

  const quarantine = async (p: UserPrincipal, actor: Actor, requestId: string, input: z.infer<typeof QuarantineBody> & { applicationId: string; incidentId?: string }): Promise<R<{ status: number; body: unknown }>> => {
    const app = await getApp(ctx.db, p, input.applicationId);
    if (!app.ok) return app;
    if (input.incidentId) {
      const incident = await incidentFor(p, input.incidentId);
      if (!incident || incident.applicationId !== input.applicationId) return notFound("incident");
    }
    const result = await txResult(ctx, async (tx) => {
      if (!(await lockApp(tx, p.tenantId, input.applicationId))) return notFound("application");
      const incidentId = input.incidentId ?? (await createManual(ctx, tx, { tenantId: p.tenantId, applicationId: input.applicationId, title: `Manual containment: ${input.reason}`, severity: input.severity ?? "high", potentialImpact: input.reason, confidence: input.confidence, affectedEndpoints: (input.scope.routes ?? []).flatMap((r) => (input.scope.methods?.length ? input.scope.methods : ["*"]).map((m) => ({ method: m, route: r }))).slice(0, 50) }, actor)).id;
      return requestQuarantine(ctx, tx, { tenantId: p.tenantId, applicationId: input.applicationId, incidentId, scope: input.scope, reason: input.reason, operationalImpact: input.operationalImpact, reviewInHours: input.reviewInHours, owner: input.owner, severity: input.severity, confidence: input.confidence, actor, requestId });
    });
    if (!result.ok) {
      await auditDenied(ctx, { tenantId: p.tenantId, actor, action: "quarantine.request", resourceType: "application", resourceId: input.applicationId, applicationId: input.applicationId, requestId, detail: { scope: input.scope } }, result.error);
      return result;
    }
    const v = result.value;
    await afterPolicyChange(ctx, p.tenantId, input.applicationId, actor, requestId);
    // Re-read: an edge deployment confirmed just now may already have moved the quarantine on.
    const fresh = await loadQuarantine(ctx.db, p.tenantId, v.quarantine.id);
    return ok({ status: v.status === "quarantining" ? 201 : 202, body: { ...v, quarantine: await viewOf(ctx, ctx.db, fresh?.quarantine ?? v.quarantine, v.bundleRevision) } });
  };

  route({ method: "POST", path: "/v1/incidents/:id/contain", auth: "user", scope: "quarantines:write", summary: "Contain an incident by quarantining its affected endpoints", params: Id, body: QuarantineBody.partial({ scope: true, reason: true }).default({}),
    handler: async ({ p, params, body, actor, requestId }) => {
      const incident = await incidentFor(p, params.id);
      if (!incident) return notFound("incident");
      const routes = [...new Set(incident.affectedEndpoints.map((e) => e.route))].slice(0, 64);
      const methods = [...new Set(incident.affectedEndpoints.map((e) => e.method).filter((m) => /^[A-Z]+$/.test(m)))].slice(0, 10);
      const scope = body.scope ?? { routes, ...(methods.length ? { methods } : {}) };
      return quarantine(p, actor, requestId, { ...body, reviewInHours: body.reviewInHours ?? 24, scope, reason: body.reason ?? `Containment of incident ${incident.id}: ${incident.title}`, severity: body.severity ?? incident.severity, confidence: body.confidence ?? incident.confidence, applicationId: incident.applicationId, incidentId: incident.id });
    } });

  route({ method: "GET", path: "/v1/incidents/:id/remediation", auth: "user", scope: "read", summary: "Remediation context for an incident", params: Id,
    handler: async ({ p, params }) => {
      const incident = await incidentFor(p, params.id);
      if (!incident) return notFound("incident");
      const [vulnRow] = incident.vulnerabilityId ? await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, incident.vulnerabilityId)).limit(1) : [];
      const exposureRows = incident.vulnerabilityId ? await ctx.db.select().from(exposures).where(and(eq(exposures.tenantId, p.tenantId), eq(exposures.applicationId, incident.applicationId), eq(exposures.vulnerabilityId, incident.vulnerabilityId))).limit(200) : [];
      const quarantineRows = await ctx.db.select().from(quarantines).where(and(eq(quarantines.tenantId, p.tenantId), eq(quarantines.incidentId, incident.id)));
      const qs = quarantineRows.map(quarantineOf);
      const policies = (await activePolicies(ctx.db, p.tenantId, incident.applicationId)).filter((x) => x.incidentId === incident.id || incident.activePolicyIds.includes(x.id));
      const exps = exposureRows.map(exposureOf);
      const openQuarantine: Quarantine | undefined = qs.find((q) => q.state !== "RESTORED");
      const upgrades = exps.map((e) => ({ package: e.package, installedVersion: e.installedVersion, fixedVersion: e.fixedVersion }));
      const recommendations = [
        ...incident.remediationRecommendations,
        ...upgrades.map((u) => (u.fixedVersion ? `Upgrade ${u.package} from ${u.installedVersion} to ${u.fixedVersion} or later.` : `No fixed version of ${u.package} is known; restrict or remove the affected functionality.`)),
        ...(openQuarantine ? [`Quarantine ${openQuarantine.id} stays in place until: ${missingItems(openQuarantine.checklist).join(", ") || "restoration is executed"}.`] : []),
      ];
      const verificationRequirements = [...incident.verificationRequirements, ...(openQuarantine ? ["Security tests pass against the fixed version", "Regression tests pass", "Fixed version deployed and vulnerable instances drained"] : [])];
      return ok({ body: { incident, vulnerability: vulnRow ? vulnOf(vulnRow) : null, exposures: exps, quarantines: qs, activePolicies: policies, dependencyUpgrades: upgrades, affectedEndpoints: incident.affectedEndpoints, recommendations, verificationRequirements, restorationChecklist: openQuarantine?.checklist ?? null, uncertainties: incident.uncertainties, generatedAt: ctx.now() } });
    } });

  /* ── quarantines ── */
  const quarantineFor = async (p: UserPrincipal, id: string) => {
    const loaded = await loadQuarantine(ctx.db, p.tenantId, id);
    return loaded && canSeeApp(p, loaded.quarantine.applicationId) ? loaded : null;
  };
  const mutateQuarantine = async <T>(p: UserPrincipal, id: string, action: string, actor: Actor, fn: (tx: Parameters<Parameters<Ctx["db"]["transaction"]>[0]>[0], q: Quarantine) => Promise<R<T>>): Promise<R<T>> => {
    const peek = await quarantineFor(p, id);
    if (!peek) return notFound("quarantine");
    const result = await txResult<T>(ctx, async (tx) => {
      await lockApp(tx, p.tenantId, peek.quarantine.applicationId);
      const locked = await loadQuarantine(tx, p.tenantId, id, true);
      return locked ? fn(tx, locked.quarantine) : notFound("quarantine");
    });
    if (!result.ok) await auditDenied(ctx, { tenantId: p.tenantId, actor, action: `quarantine.${action}`, resourceType: "quarantine", resourceId: id, applicationId: peek.quarantine.applicationId }, result.error);
    else if (action === "restore") await afterPolicyChange(ctx, p.tenantId, peek.quarantine.applicationId, actor);
    return result;
  };
  const view = async (p: UserPrincipal, id: string) => {
    const loaded = await loadQuarantine(ctx.db, p.tenantId, id);
    return loaded ? viewOf(ctx, ctx.db, loaded.quarantine, loaded.bundleRevision) : null;
  };

  route({
    method: "GET", path: "/v1/quarantines", auth: "user", scope: "read", summary: "List quarantines",
    query: PageQuerySchema.extend({ applicationId: z.string().optional(), state: z.enum(QUARANTINE_STATES).optional(), incidentId: z.string().optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, quarantines.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(quarantines).where(and(eq(quarantines.tenantId, p.tenantId), scope.value, query.state ? eq(quarantines.state, query.state) : undefined, query.incidentId ? eq(quarantines.incidentId, query.incidentId) : undefined, cursorWhere(quarantines.createdAt, quarantines.id, query))).orderBy(desc(quarantines.createdAt), desc(quarantines.id)).limit(query.limit + 1);
      const page = toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), (r) => r);
      return ok({ body: { items: await Promise.all(page.items.map((r) => viewOf(ctx, ctx.db, quarantineOf(r), r.bundleRevision))), nextCursor: page.nextCursor } });
    },
  });

  route({ method: "POST", path: "/v1/quarantines", auth: "user", scope: "quarantines:write", summary: "Quarantine a narrowly scoped set of endpoints", body: QuarantineBody.extend({ applicationId: z.string(), incidentId: z.string().max(128).optional() }),
    handler: ({ p, body, actor, requestId }) => quarantine(p, actor, requestId, body) });

  route({ method: "GET", path: "/v1/quarantines/:id", auth: "user", scope: "read", summary: "Get a quarantine", params: Id, handler: async ({ p, params }) => {
    const loaded = await quarantineFor(p, params.id);
    return loaded ? ok({ body: await viewOf(ctx, ctx.db, loaded.quarantine, loaded.bundleRevision) }) : notFound("quarantine");
  } });

  route({ method: "PATCH", path: "/v1/quarantines/:id/checklist", auth: "user", scope: "incidents:write", summary: "Record restoration checklist evidence (authorization excluded)", params: Id,
    body: z.object({ fixImplemented: z.boolean().optional(), securityTestsPass: z.boolean().optional(), regressionTestsPass: z.boolean().optional(), fixedVersionDeployed: z.boolean().optional(), vulnerableInstancesDrained: z.boolean().optional(), evidence: z.string().max(2000).optional() }).strict(),
    handler: async ({ p, params, body, actor }) => {
      const { evidence, ...patch } = body;
      const r = await mutateQuarantine(p, params.id, "checklist", actor, async (tx, q) => ok(await updateChecklist(ctx, tx, q, patch, actor, evidence)));
      if (!r.ok) return r;
      return ok({ body: await view(p, params.id) });
    } });

  route({ method: "POST", path: "/v1/quarantines/:id/request-restoration", auth: "user", scope: "restoration:request", summary: "Ask for restoration authorization", params: Id, body: z.object({ note: z.string().max(1000).optional() }).default({}),
    handler: async ({ p, params, actor }) => {
      const r = await mutateQuarantine(p, params.id, "request-restoration", actor, (tx, q) => requestRestoration(ctx, tx, q, actor));
      if (!r.ok) return r;
      return ok({ status: 202, body: { status: "pending-approval", quarantine: await view(p, params.id), approval: r.value.approval, missing: r.value.missing } });
    } });

  route({ method: "POST", path: "/v1/quarantines/:id/restore", auth: "user", scope: "quarantines:write", summary: "Lift a quarantine (all six checklist items + authority)", params: Id,
    handler: async ({ p, params, actor, requestId }) => {
      const r = await mutateQuarantine(p, params.id, "restore", actor, (tx, q) => restore(ctx, tx, q, actor, requestId));
      if (!r.ok) return r;
      return ok({ body: { quarantine: await view(p, params.id), policy: r.value.policy, bundleRevision: r.value.bundleRevision } });
    } });

  /* ── verifications ── */
  route({
    method: "GET", path: "/v1/verifications", auth: "user", scope: "read", summary: "List verification jobs", query: PageQuerySchema.extend({ applicationId: z.string().optional(), incidentId: z.string().optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, verificationJobs.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(verificationJobs).where(and(eq(verificationJobs.tenantId, p.tenantId), scope.value, query.incidentId ? eq(verificationJobs.incidentId, query.incidentId) : undefined, cursorWhere(verificationJobs.createdAt, verificationJobs.id, query))).orderBy(desc(verificationJobs.createdAt), desc(verificationJobs.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), jobOf) });
    },
  });

  route({ method: "POST", path: "/v1/verifications", auth: "user", scope: "verification:request", summary: "Queue a verification job",
    body: z.object({ applicationId: z.string(), kind: VerificationJobSchema.shape.kind, incidentId: z.string().max(128).optional(), target: VerificationJobSchema.shape.target.default({}) }),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      if (body.incidentId && !(await incidentFor(p, body.incidentId))) return notFound("incident");
      const now = ctx.now();
      const job: VerificationJob = { id: newId("ver"), tenantId: p.tenantId, applicationId: body.applicationId, incidentId: body.incidentId ?? null, kind: body.kind, target: body.target, status: "queued", result: null, securityTestsPass: null, regressionTestsPass: null, evidence: [], limitations: [], createdAt: now, finishedAt: null };
      await ctx.db.insert(verificationJobs).values({ id: job.id, tenantId: p.tenantId, applicationId: job.applicationId, incidentId: job.incidentId, status: job.status, data: job, createdAt: now, updatedAt: now });
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "verification.request", resourceType: "verification", resourceId: job.id, applicationId: job.applicationId, requestId, detail: { kind: job.kind, incidentId: job.incidentId } });
      return ok({ status: 201, body: job });
    } });

  const jobFor = async (p: UserPrincipal, id: string) => {
    const [row] = await ctx.db.select().from(verificationJobs).where(and(eq(verificationJobs.id, id), eq(verificationJobs.tenantId, p.tenantId))).limit(1);
    return row && canSeeApp(p, row.applicationId) ? jobOf(row) : null;
  };
  route({ method: "GET", path: "/v1/verifications/:id", auth: "user", scope: "read", summary: "Get a verification job", params: Id, handler: async ({ p, params }) => {
    const job = await jobFor(p, params.id);
    return job ? ok({ body: job }) : notFound("verification");
  } });

  route({ method: "POST", path: "/v1/verifications/:id/result", auth: "user", scope: "verification:report", summary: "Report progress or the result of a verification job", params: Id,
    body: z.object({ status: z.enum(["running", "completed", "failed", "timed-out"]), result: z.enum(VERIFICATION_RESULTS).optional(), securityTestsPass: z.boolean().optional(), regressionTestsPass: z.boolean().optional(), evidence: VerificationJobSchema.shape.evidence.max(200).optional(), limitations: z.array(z.string().max(1000)).max(50).optional() }),
    handler: async ({ p, params, body, actor, requestId }) => {
      const job = await jobFor(p, params.id);
      if (!job) return notFound("verification");
      if (job.status !== "queued" && job.status !== "running") return { ok: false, error: { status: 409, code: "illegal_transition", message: `verification is already ${job.status}`, details: { from: job.status, to: body.status, allowed: [] } } };
      const now = ctx.now();
      const done = body.status !== "running";
      const next: VerificationJob = { ...job, status: body.status, result: body.result ?? job.result, securityTestsPass: body.securityTestsPass ?? job.securityTestsPass, regressionTestsPass: body.regressionTestsPass ?? job.regressionTestsPass, evidence: body.evidence ?? job.evidence, limitations: body.limitations ?? job.limitations, finishedAt: done ? now : null };
      await ctx.db.transaction(async (tx) => {
        await tx.update(verificationJobs).set({ status: next.status, data: next, updatedAt: now }).where(eq(verificationJobs.id, job.id));
        if (done) await tx.insert(verificationResults).values({ id: newId("vrs"), tenantId: p.tenantId, jobId: job.id, result: next.result, data: { status: next.status, securityTestsPass: next.securityTestsPass, regressionTestsPass: next.regressionTestsPass, evidence: next.evidence, limitations: next.limitations }, at: now });
        await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "verification.result", resourceType: "verification", resourceId: job.id, applicationId: job.applicationId, requestId, detail: { status: next.status, result: next.result } });
        if (next.status === "completed" && job.incidentId && job.kind !== "policy-validation") {
          await timeline(ctx, tx, p.tenantId, job.incidentId, "verification", actor, `Verification ${job.id}: ${next.result ?? "no result"}`, { securityTestsPass: next.securityTestsPass, regressionTestsPass: next.regressionTestsPass });
          const open = await tx.select().from(quarantines).where(and(eq(quarantines.tenantId, p.tenantId), eq(quarantines.incidentId, job.incidentId), inArray(quarantines.state, ["QUARANTINING", "PARTIALLY_QUARANTINED", "QUARANTINED", "REMEDIATION_IN_PROGRESS", "VERIFYING", "READY_FOR_RESTORATION"]))).for("update");
          // Test outcomes are copied as reported — a failing run flips the item back to false.
          for (const row of open) await updateChecklist(ctx, tx, quarantineOf(row), { ...(next.securityTestsPass === null ? {} : { securityTestsPass: next.securityTestsPass }), ...(next.regressionTestsPass === null ? {} : { regressionTestsPass: next.regressionTestsPass }) }, actor, `verification ${job.id}`);
        }
      });
      return ok({ body: next });
    } });
}
