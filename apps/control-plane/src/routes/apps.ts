import { newId } from "@fence/db";
import { agents, apiTokens, applications, auditEvents, authorityGrants, baselines, dependencies, deployments, endpoints, incidents, integrations, inventoryImports, policies, quarantines, slackOutbox } from "@fence/db/schema";
import { generateToken, hashToken } from "@fence/security";
import { AUTHORITY_ACTIONS, AuthorityActionSchema, AuthorityModeSchema, DependencySchema, ok, type ProtectionStatus, SeveritySchema } from "@fence/shared-types";
import { and, desc, eq, gt, ilike, inArray, isNull, notInArray, sql } from "drizzle-orm";
import type { AnyPgColumn } from "drizzle-orm/pg-core";
import { z } from "zod";
import { createGitHubTokenClient, parseRepository } from "../adapters/github";
import { probeSlackToken, slackSettings } from "../adapters/slack";
import { appScope, audit, canSeeApp, type Ctx, cursorWhere, fail, getApp, notFound, toPage, type UserPrincipal } from "../core";
import { PageQuerySchema, type RouteFn } from "../http";
import { authorize, getMatrix, setGrant, toGrant } from "../services/authority";
import { agentStatus, cutBundle } from "../services/bundles";
import { describeExternalIntegrations, isExternalProvider, parseExternalConfig, probeExternalConfig } from "../services/external-enforcement";
import { matchApplicationExposures } from "../services/vulnerabilities";

const Id = z.object({ id: z.string().max(128) });
type AppRow = typeof applications.$inferSelect;
const appDto = (a: AppRow) => ({ id: a.id, tenantId: a.tenantId, name: a.name, slug: a.slug, environment: a.environment, protectionPaused: a.protectionPaused, createdAt: a.createdAt, updatedAt: a.updatedAt });
const slugify = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60) || "app";

const LimitsSchema = z.object({ minSeverity: SeveritySchema.optional(), minConfidence: z.number().min(0).max(1).optional(), maxEndpoints: z.number().int().min(0).optional(), maxSessions: z.number().int().min(0).optional(), maxActionsPerHour: z.number().int().min(0).optional(), maxDurationSeconds: z.number().int().min(0).optional() }).strict();

/** Lowercase OSV-style ecosystem from a CycloneDX purl ("pkg:nuget/Castle.Core/4.4.0" -> "nuget"); npm everywhere else. */
export function ecosystemFromPurl(purl: unknown): string {
  if (typeof purl !== "string" || !purl.startsWith("pkg:")) return "npm";
  const slug = purl.slice("pkg:".length).trim().split("/")[0] ?? "";
  const ecosystem = slug.split("@")[0]?.trim().toLowerCase() ?? "";
  return ecosystem ? ecosystem.slice(0, 40) : "npm";
}

export function parseInventory(format: string, data: unknown): { deps: { name: string; version: string; ecosystem: string; direct: boolean | null }[]; source: "lockfile" | "sbom" } | null {
  let doc: unknown = data;
  if (typeof data === "string") {
    try {
      doc = JSON.parse(data);
    } catch {
      return null;
    }
  }
  const rec = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
  const root = rec(doc);
  if (format === "dependencies") {
    const parsed = z.array(DependencySchema).max(20_000).safeParse(Array.isArray(doc) ? doc : root?.dependencies);
    return parsed.success ? { deps: parsed.data.map((d) => ({ name: d.name, version: d.version, ecosystem: d.ecosystem, direct: d.direct ?? null })), source: "lockfile" } : null;
  }
  if (format === "package-lock") {
    const packages = rec(root?.packages);
    if (!packages) return null;
    const rootDeps = rec(packages[""]);
    const direct = new Set([...Object.keys(rec(rootDeps?.dependencies) ?? {}), ...Object.keys(rec(rootDeps?.devDependencies) ?? {})]);
    const deps = Object.entries(packages).flatMap(([path, v]) => {
      const version = rec(v)?.version;
      const name = path.split("node_modules/").pop();
      return path !== "" && name && typeof version === "string" ? [{ name, version, ecosystem: "npm", direct: direct.has(name) && path === `node_modules/${name}` }] : [];
    });
    return { deps, source: "lockfile" };
  }
  if (format === "cyclonedx") {
    if (!Array.isArray(root?.components)) return null;
    const deps = root.components.flatMap((c: unknown) => {
      const o = rec(c);
      const name = typeof o?.group === "string" && o.group ? `${o.group}/${o?.name}` : o?.name;
      return typeof name === "string" && typeof o?.version === "string" ? [{ name, version: o.version, ecosystem: ecosystemFromPurl(o?.purl), direct: null }] : [];
    });
    return { deps, source: "sbom" };
  }
  return null;
}

export function appRoutes(route: RouteFn, ctx: Ctx): void {
  route({ method: "GET", path: "/v1/me", auth: "user", summary: "Current principal", handler: async ({ p }) => ok({ body: { kind: p.kind, tenantId: p.tenantId, userId: p.userId, role: p.role, scopes: [...p.scopes], applicationIds: p.applicationIds } }) });

  route({
    method: "GET", path: "/v1/applications", auth: "user", scope: "read", summary: "List applications", query: PageQuerySchema,
    handler: async ({ p, query }) => {
      const scope = appScope(p, applications.id, undefined);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(applications).where(and(eq(applications.tenantId, p.tenantId), isNull(applications.deletedAt), scope.value, cursorWhere(applications.createdAt, applications.id, query))).orderBy(desc(applications.createdAt), desc(applications.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), appDto) });
    },
  });

  route({
    method: "POST", path: "/v1/applications", auth: "user", scope: "integrations:write", summary: "Create an application and its first agent key",
    body: z.object({ name: z.string().min(1).max(120), slug: z.string().regex(/^[a-z0-9-]{1,60}$/).optional(), environment: z.string().max(40).default("production") }),
    handler: async ({ p, body, actor, requestId }) => {
      if (p.applicationIds !== null) return fail(403, "forbidden", "tokens with an application allow-list cannot create applications");
      const now = ctx.now();
      const slug = body.slug ?? slugify(body.name);
      const key = generateToken("fence_ak");
      const created = await ctx.db.transaction(async (tx) => {
        const [app] = await tx.insert(applications).values({ id: newId("app"), tenantId: p.tenantId, name: body.name, slug, environment: body.environment, createdAt: now, updatedAt: now }).onConflictDoNothing().returning();
        if (!app) return null;
        await tx.insert(apiTokens).values({ id: newId("tok"), tenantId: p.tenantId, kind: "agent", tokenHash: hashToken(key), applicationId: app.id, scopes: [], label: "default", createdAt: now });
        await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "application.create", resourceType: "application", resourceId: app.id, applicationId: app.id, requestId, detail: { slug } });
        return app;
      });
      if (!created) return fail(409, "conflict", `an application with slug "${slug}" already exists`);
      return ok({ status: 201, body: { application: appDto(created), agentKey: key } });
    },
  });

  route({ method: "GET", path: "/v1/applications/:id", auth: "user", scope: "read", summary: "Get an application", params: Id, handler: async ({ p, params }) => {
    const app = await getApp(ctx.db, p, params.id);
    return app.ok ? ok({ body: appDto(app.value) }) : app;
  } });

  route({
    method: "PATCH", path: "/v1/applications/:id", auth: "user", scope: "integrations:write", summary: "Rename an application", params: Id, body: z.object({ name: z.string().min(1).max(120).optional(), environment: z.string().max(40).optional() }),
    handler: async ({ p, params, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      const [row] = await ctx.db.update(applications).set({ ...(body.name ? { name: body.name } : {}), ...(body.environment ? { environment: body.environment } : {}), updatedAt: ctx.now() }).where(eq(applications.id, params.id)).returning();
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "application.update", resourceType: "application", resourceId: params.id, applicationId: params.id, requestId, detail: body });
      return row ? ok({ body: appDto(row) }) : notFound("application");
    },
  });

  route({
    method: "DELETE", path: "/v1/applications/:id", auth: "user", scope: "integrations:write", summary: "Delete an application (soft delete; agent keys revoked)", params: Id,
    handler: async ({ p, params, actor, requestId }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      const now = ctx.now();
      await ctx.db.transaction(async (tx) => {
        await tx.update(applications).set({ deletedAt: now, slug: `${app.value.slug}--deleted-${now}` }).where(eq(applications.id, params.id));
        await tx.update(apiTokens).set({ revokedAt: now }).where(and(eq(apiTokens.tenantId, p.tenantId), eq(apiTokens.applicationId, params.id)));
        await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "application.delete", resourceType: "application", resourceId: params.id, applicationId: params.id, requestId });
      });
      return ok({ status: 204 });
    },
  });

  route({
    method: "POST", path: "/v1/applications/:id/agent-keys", auth: "user", scope: "integrations:write", summary: "Issue an agent key (shown once)", params: Id, body: z.object({ label: z.string().max(60).default("agent") }).default({}),
    handler: async ({ p, params, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      const key = generateToken("fence_ak");
      const id = newId("tok");
      const now = ctx.now();
      await ctx.db.insert(apiTokens).values({ id, tenantId: p.tenantId, kind: "agent", tokenHash: hashToken(key), applicationId: params.id, scopes: [], label: body.label, createdAt: now });
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "agent-key.create", resourceType: "api-token", resourceId: id, applicationId: params.id, requestId, detail: { label: body.label } });
      return ok({ status: 201, body: { id, key, label: body.label, createdAt: now } });
    },
  });

  route({
    method: "GET", path: "/v1/applications/:id/install", auth: "user", scope: "read", summary: "Install snippet for the runtime agent", params: Id,
    handler: async ({ p, params }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      const env = { FENCE_CONTROL_PLANE_URL: ctx.config.publicUrl, FENCE_APP_ID: app.value.id, FENCE_API_KEY: "<agent key from POST /v1/applications/:id/agent-keys>" };
      const commands = { install: "npm install @fence/node", commonjs: "node --require @fence/node/register server.js", esm: "node --import @fence/node/register server.mjs" };
      const snippet = [commands.install, ...Object.entries(env).map(([k, v]) => `export ${k}="${v}"`), commands.commonjs].join("\n");
      return ok({ body: { applicationId: app.value.id, controlPlaneUrl: ctx.config.publicUrl, packageName: "@fence/node", env, commands, snippet } });
    },
  });

  route({
    method: "GET", path: "/v1/applications/:id/status", auth: "user", scope: "read", summary: "Independent protection facts for one application", params: Id,
    handler: async ({ p, params }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      const where = (t: { tenantId: AnyPgColumn; applicationId: AnyPgColumn }) => and(eq(t.tenantId, p.tenantId), eq(t.applicationId, params.id));
      const agentRows = await ctx.db.select().from(agents).where(where(agents));
      const statuses = agentRows.map((a) => agentStatus(ctx, a.lastSeenAt));
      const live = agentRows.filter((_, i) => statuses[i] === "live");
      const active = await ctx.db.select({ status: policies.status, category: policies.category }).from(policies).where(and(where(policies), inArray(policies.status, ["SHADOW", "ENFORCING"])));
      const [baseline] = await ctx.db.select().from(baselines).where(and(eq(baselines.applicationId, params.id), eq(baselines.tenantId, p.tenantId))).limit(1);
      const [q] = await ctx.db.select({ n: sql<number>`count(*)::int` }).from(quarantines).where(and(where(quarantines), notInArray(quarantines.state, ["RESTORED", "THREAT_IDENTIFIED"])));
      const [inc] = await ctx.db.select({ n: sql<number>`count(*)::int` }).from(incidents).where(and(where(incidents), notInArray(incidents.state, ["RESOLVED", "DISMISSED"])));
      const connected = await ctx.db.select({ provider: integrations.provider }).from(integrations).where(and(eq(integrations.tenantId, p.tenantId), eq(integrations.connected, true), inArray(integrations.provider, ["cloudflare", "vercel"])));
      const degraded: string[] = [];
      if (agentRows.length > 0 && live.length === 0) degraded.push("no-live-agents");
      if (live.some((a) => a.bundleStale)) degraded.push("stale-bundle");
      if (live.some((a) => a.activeBundleRevision < app.value.bundleRevision)) degraded.push("propagation-incomplete");
      if (live.some((a) => a.droppedEventsTotal > 0)) degraded.push("telemetry-dropped");
      if (live.some((a) => a.info.unsupported.length > 0)) degraded.push("unsupported-features");
      if (app.value.protectionPaused) degraded.push("protection-paused");
      const enforcing = active.filter((x) => x.status === "ENFORCING");
      const status: ProtectionStatus = {
        installed: agentRows.length > 0,
        observing: live.length > 0,
        learning: live.length > 0 && !baseline?.approvedRevisionId,
        globalRulesActive: enforcing.some((x) => x.category === "global-vulnerability") && !app.value.protectionPaused,
        behavioralRulesApproved: active.some((x) => x.category === "behavioral"),
        behavioralEnforcementActive: enforcing.some((x) => x.category === "behavioral") && !app.value.protectionPaused && live.length > 0,
        externalEnforcementConnected: connected.length > 0,
        appCloneAvailable: false,
        degraded,
      };
      return ok({ body: { ...status, applicationId: params.id, protectionPaused: app.value.protectionPaused, agents: { live: live.length, stale: statuses.filter((s) => s === "stale").length, offline: statuses.filter((s) => s === "offline").length }, activeBundleRevision: app.value.bundleRevision || null, enforcingPolicies: enforcing.length, shadowPolicies: active.length - enforcing.length, activeQuarantines: q?.n ?? 0, openIncidents: inc?.n ?? 0 } });
    },
  });

  for (const paused of [true, false]) {
    route({
      method: "POST", path: `/v1/applications/:id/${paused ? "pause" : "resume"}`, auth: "user", scope: "policies:write", summary: paused ? "Pause protection (agents become observe-only)" : "Resume protection", params: Id, body: z.object({ reason: z.string().max(500).optional() }).default({}),
      handler: async ({ p, params, body, actor, requestId }) => {
        const app = await getApp(ctx.db, p, params.id);
        if (!app.ok) return app;
        const out = await ctx.db.transaction(async (tx) => {
          const [row] = await tx.update(applications).set({ protectionPaused: paused, updatedAt: ctx.now() }).where(eq(applications.id, params.id)).returning();
          await audit(ctx, tx, { tenantId: p.tenantId, actor, action: paused ? "application.pause" : "application.resume", resourceType: "application", resourceId: params.id, applicationId: params.id, requestId, detail: { reason: body.reason ?? null } });
          const bundleRevision = await cutBundle(ctx, tx, p.tenantId, params.id, paused ? "protection paused" : "protection resumed");
          return { row, bundleRevision };
        });
        return out.row ? ok({ body: { application: appDto(out.row), bundleRevision: out.bundleRevision } }) : notFound("application");
      },
    });
  }

  /* ── deployments / agents / inventory / endpoints ── */
  const ListByApp = PageQuerySchema.extend({ applicationId: z.string().max(128).optional() });

  route({
    method: "GET", path: "/v1/deployments", auth: "user", scope: "read", summary: "List deployments", query: ListByApp,
    handler: async ({ p, query }) => {
      const scope = appScope(p, deployments.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select({ d: deployments, agentCount: sql<number>`(select count(*)::int from runtime_agents a where a.deployment_id = "deployments"."id")` }).from(deployments).where(and(eq(deployments.tenantId, p.tenantId), scope.value, cursorWhere(deployments.lastSeenAt, deployments.id, query))).orderBy(desc(deployments.lastSeenAt), desc(deployments.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.d.lastSeenAt, id: r.d.id }), (r) => ({ ...r.d, agentCount: r.agentCount })) });
    },
  });
  route({ method: "GET", path: "/v1/deployments/:id", auth: "user", scope: "read", summary: "Get a deployment", params: Id, handler: async ({ p, params }) => {
    const [row] = await ctx.db.select().from(deployments).where(and(eq(deployments.id, params.id), eq(deployments.tenantId, p.tenantId))).limit(1);
    if (!row || !(await getApp(ctx.db, p, row.applicationId)).ok) return notFound("deployment");
    const [c] = await ctx.db.select({ n: sql<number>`count(*)::int` }).from(agents).where(eq(agents.deploymentId, row.id));
    return ok({ body: { ...row, agentCount: c?.n ?? 0 } });
  } });

  const agentDto = (a: typeof agents.$inferSelect) => ({ id: a.id, tenantId: a.tenantId, applicationId: a.applicationId, deploymentId: a.deploymentId, instanceId: a.instanceId, ...a.info, status: agentStatus(ctx, a.lastSeenAt), activeBundleRevision: a.activeBundleRevision, bundleStale: a.bundleStale, protectionPaused: a.protectionPaused, queueDepth: a.queueDepth, droppedEventsTotal: a.droppedEventsTotal, evalP50Us: a.evalP50Us, evalP99Us: a.evalP99Us, registeredAt: a.registeredAt, lastSeenAt: a.lastSeenAt });
  route({
    method: "GET", path: "/v1/agents", auth: "user", scope: "read", summary: "List runtime agents", query: ListByApp.extend({ status: z.enum(["live", "stale", "offline"]).optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, agents.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const now = ctx.now();
      const status = query.status === "live" ? gt(agents.lastSeenAt, now - ctx.config.agentLiveMs) : query.status === "stale" ? sql`${agents.lastSeenAt} <= ${now - ctx.config.agentLiveMs} and ${agents.lastSeenAt} > ${now - ctx.config.agentStaleMs}` : query.status === "offline" ? sql`${agents.lastSeenAt} <= ${now - ctx.config.agentStaleMs}` : undefined;
      const rows = await ctx.db.select().from(agents).where(and(eq(agents.tenantId, p.tenantId), scope.value, status, cursorWhere(agents.registeredAt, agents.id, query))).orderBy(desc(agents.registeredAt), desc(agents.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.registeredAt, id: r.id }), agentDto) });
    },
  });
  route({ method: "GET", path: "/v1/agents/:id", auth: "user", scope: "read", summary: "Get a runtime agent", params: Id, handler: async ({ p, params }) => {
    const [row] = await ctx.db.select().from(agents).where(and(eq(agents.id, params.id), eq(agents.tenantId, p.tenantId))).limit(1);
    return row && (await getApp(ctx.db, p, row.applicationId)).ok ? ok({ body: agentDto(row) }) : notFound("agent");
  } });

  route({
    method: "GET", path: "/v1/inventory", auth: "user", scope: "read", summary: "List dependencies in the application inventory", query: ListByApp.extend({ source: z.enum(["runtime", "lockfile", "sbom"]).optional(), q: z.string().max(100).optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, dependencies.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(dependencies).where(and(eq(dependencies.tenantId, p.tenantId), scope.value, query.source ? eq(dependencies.source, query.source) : undefined, query.q ? ilike(dependencies.name, `%${query.q.replace(/[%_\\]/g, "\\$&")}%`) : undefined, cursorWhere(dependencies.firstSeenAt, dependencies.id, query))).orderBy(desc(dependencies.firstSeenAt), desc(dependencies.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.firstSeenAt, id: r.id }), ({ tenantId: _t, ...rest }) => rest) });
    },
  });

  route({
    method: "POST", path: "/v1/inventory/import", auth: "user", scope: "integrations:write", summary: "Import a lockfile or SBOM into the inventory",
    body: z.object({ applicationId: z.string(), format: z.enum(["package-lock", "cyclonedx", "dependencies"]), data: z.union([z.string().max(8_000_000), z.record(z.unknown()), z.array(z.unknown())]) }),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const parsed = parseInventory(body.format, body.data);
      if (!parsed) return fail(400, "validation_failed", `data is not a valid ${body.format} document`);
      const now = ctx.now();
      // The key includes the ecosystem: two ecosystems shipping the same name@version are two distinct dependencies.
      const unique = [...new Map(parsed.deps.filter((d) => d.name.length <= 214 && d.version.length <= 64).map((d) => [`${d.ecosystem}:${d.name}@${d.version}`, d])).values()].slice(0, 20_000);
      for (let i = 0; i < unique.length; i += 500) {
        // The stored ecosystem follows the newest import: a corrected SBOM (a purl typed right) must not stay stale.
        await ctx.db.insert(dependencies).values(unique.slice(i, i + 500).map((d) => ({ id: newId("dpn"), tenantId: p.tenantId, applicationId: body.applicationId, name: d.name, version: d.version, ecosystem: d.ecosystem, direct: d.direct, source: parsed.source, firstSeenAt: now, lastSeenAt: now }))).onConflictDoUpdate({ target: [dependencies.applicationId, dependencies.name, dependencies.version, dependencies.source], set: { lastSeenAt: now, ecosystem: sql`excluded.ecosystem` } });
      }
      await ctx.db.insert(inventoryImports).values({ id: newId("inv"), tenantId: p.tenantId, applicationId: body.applicationId, format: body.format, source: parsed.source, imported: unique.length, createdAt: now });
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "inventory.import", resourceType: "application", resourceId: body.applicationId, applicationId: body.applicationId, requestId, detail: { format: body.format, imported: unique.length } });
      const exposuresCreated = await matchApplicationExposures(ctx, p.tenantId, body.applicationId);
      return ok({ status: 201, body: { imported: unique.length, source: parsed.source, exposuresCreated } });
    },
  });

  route({
    method: "GET", path: "/v1/endpoints", auth: "user", scope: "read", summary: "List discovered endpoints (most hits first)", query: ListByApp,
    handler: async ({ p, query }) => {
      const scope = appScope(p, endpoints.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(endpoints).where(and(eq(endpoints.tenantId, p.tenantId), scope.value, cursorWhere(endpoints.hits, endpoints.id, query))).orderBy(desc(endpoints.hits), desc(endpoints.id)).limit(query.limit + 1);
      const active = await ctx.db.select({ data: quarantines.data }).from(quarantines).where(and(eq(quarantines.tenantId, p.tenantId), inArray(quarantines.state, ["QUARANTINING", "PARTIALLY_QUARANTINED", "QUARANTINED", "REMEDIATION_IN_PROGRESS", "VERIFYING", "READY_FOR_RESTORATION"])));
      const routes = new Set(active.flatMap((q) => { const d = q.data as { applicationId?: string; scope?: { routes?: string[] } }; return (d.scope?.routes ?? []).map((r) => `${d.applicationId} ${r}`); }));
      return ok({ body: toPage(rows, query, (r) => ({ k: r.hits, id: r.id }), ({ tenantId: _t, ...r }) => ({ ...r, quarantined: routes.has(`${r.applicationId} ${r.route}`) })) });
    },
  });

  /* ── authority ── */
  route({
    method: "GET", path: "/v1/authority", auth: "user", scope: "read", summary: "Authority matrix for an application", query: z.object({ applicationId: z.string() }),
    handler: async ({ p, query }) => {
      const app = await getApp(ctx.db, p, query.applicationId);
      return app.ok ? ok({ body: await getMatrix(ctx.db, p.tenantId, query.applicationId, ctx.now()) }) : app;
    },
  });
  route({
    method: "PUT", path: "/v1/authority", auth: "user", scope: "authority:write", summary: "Set delegated authority per action",
    body: z.object({ applicationId: z.string(), matrix: z.record(AuthorityActionSchema, z.object({ mode: AuthorityModeSchema, limits: LimitsSchema.optional(), expiresAt: z.number().int().nullable().optional() })) }),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      await ctx.db.transaction(async (tx) => {
        for (const action of AUTHORITY_ACTIONS) {
          const value = body.matrix[action];
          if (!value) continue;
          const grantId = await setGrant(tx, p.tenantId, body.applicationId, action, value, `${actor.type}:${actor.id}`, ctx.now());
          await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "authority.grant", resourceType: "authority-grant", resourceId: grantId, applicationId: body.applicationId, requestId, detail: { action, mode: value.mode, limits: value.limits ?? {}, expiresAt: value.expiresAt ?? null } });
        }
      });
      return ok({ body: await getMatrix(ctx.db, p.tenantId, body.applicationId, ctx.now()) });
    },
  });
  route({
    method: "GET", path: "/v1/authority/grants", auth: "user", scope: "read", summary: "Authority grant history", query: ListByApp,
    handler: async ({ p, query }) => {
      const scope = appScope(p, authorityGrants.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(authorityGrants).where(and(eq(authorityGrants.tenantId, p.tenantId), scope.value, cursorWhere(authorityGrants.createdAt, authorityGrants.id, query))).orderBy(desc(authorityGrants.createdAt), desc(authorityGrants.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), toGrant) });
    },
  });
  route({
    method: "POST", path: "/v1/authority/grants/:id/revoke", auth: "user", scope: "authority:write", summary: "Revoke a grant (action falls back to its default)", params: Id,
    handler: async ({ p, params, actor, requestId }) => {
      const [row] = await ctx.db.select().from(authorityGrants).where(and(eq(authorityGrants.id, params.id), eq(authorityGrants.tenantId, p.tenantId))).limit(1);
      if (!row || !(await getApp(ctx.db, p, row.applicationId)).ok) return notFound("grant");
      const [updated] = await ctx.db.update(authorityGrants).set({ revokedAt: row.revokedAt ?? ctx.now() }).where(eq(authorityGrants.id, row.id)).returning();
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "authority.revoke", resourceType: "authority-grant", resourceId: row.id, applicationId: row.applicationId, requestId, detail: { action: row.action } });
      return updated ? ok({ body: toGrant(updated) }) : notFound("grant");
    },
  });
  route({
    method: "POST", path: "/v1/authority/check", auth: "user", scope: "read", summary: "Dry-run the authority decision",
    body: z.object({ applicationId: z.string(), action: AuthorityActionSchema, context: z.object({ severity: SeveritySchema.optional(), confidence: z.number().min(0).max(1).optional(), endpoints: z.number().int().min(0).optional(), sessions: z.number().int().min(0).optional(), durationSeconds: z.number().int().min(0).optional() }).default({}) }),
    handler: async ({ p, body, actor }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const r = await authorize(ctx, ctx.db, { tenantId: p.tenantId, applicationId: body.applicationId, action: body.action, context: body.context, actor, dryRun: true });
      return ok({ body: { decision: r.decision, reason: r.reason, mode: r.mode, limits: r.limits } });
    },
  });

  /* ── audit ── */
  route({
    method: "GET", path: "/v1/audit", auth: "user", scope: "read", summary: "Audit log",
    query: ListByApp.extend({ action: z.string().max(80).optional(), resourceType: z.string().max(80).optional(), resourceId: z.string().max(128).optional(), actorId: z.string().max(128).optional(), since: z.coerce.number().optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, auditEvents.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(auditEvents).where(and(eq(auditEvents.tenantId, p.tenantId), scope.value, query.action ? eq(auditEvents.action, query.action) : undefined, query.resourceType ? eq(auditEvents.resourceType, query.resourceType) : undefined, query.resourceId ? eq(auditEvents.resourceId, query.resourceId) : undefined, query.actorId ? eq(auditEvents.actorId, query.actorId) : undefined, query.since ? gt(auditEvents.at, query.since) : undefined, cursorWhere(auditEvents.at, auditEvents.id, query))).orderBy(desc(auditEvents.at), desc(auditEvents.id)).limit(query.limit + 1);
      return ok({ body: toPage(rows, query, (r) => ({ k: r.at, id: r.id }), ({ expiresAt: _e, ...r }) => r) });
    },
  });

  /* ── integrations ── */
  const Provider = z.object({ provider: z.enum(["slack", "github", "cloudflare", "vercel"]) });
  const isConnected = async (tenantId: string, provider: string) => {
    const [row] = await ctx.db.select({ connected: integrations.connected }).from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.provider, provider))).limit(1);
    return row?.connected ?? false;
  };
  const externalFor = async (p: UserPrincipal) => {
    const all = await describeExternalIntegrations(ctx, p.tenantId);
    // The bound application is only named to principals that can see it.
    const visible = <T extends { applicationId?: string | null }>(s: T): T => (s.applicationId && !canSeeApp(p, s.applicationId) ? { ...s, applicationId: null } : s);
    return { vercel: visible(all.vercel), cloudflare: visible(all.cloudflare) };
  };
  route({ method: "GET", path: "/v1/integrations", auth: "user", scope: "read", summary: "Integration status", handler: async ({ p }) => {
    const slack = await slackSettings(ctx.db, p.tenantId);
    const external = await externalFor(p);
    return ok({ body: { slack: { connected: true, mode: slack.mode, channel: slack.channel, lastDelivery: slack.lastDelivery }, github: { connected: await isConnected(p.tenantId, "github") }, cloudflare: external.cloudflare, vercel: external.vercel } });
  } });
  route({
    method: "GET", path: "/v1/integrations/slack/local-outbox", auth: "user", scope: "read", summary: "Messages captured by the local Slack adapter", query: z.object({ limit: z.coerce.number().int().min(1).max(200).default(50) }),
    handler: async ({ p, query }) => {
      // Outbox rows are tenant-wide and not tied to an application, so a token confined to some applications gets none of them.
      if (p.applicationIds !== null) return fail(403, "forbidden", "tokens with an application allow-list cannot read the tenant outbox");
      const rows = await ctx.db.select().from(slackOutbox).where(eq(slackOutbox.tenantId, p.tenantId)).orderBy(desc(slackOutbox.at), desc(slackOutbox.id)).limit(query.limit);
      return ok({ body: { items: rows.map(({ tenantId: _t, ...r }) => r) } });
    },
  });
  route({
    method: "POST", path: "/v1/integrations/:provider/connect", auth: "user", scope: "integrations:write", summary: "Connect an integration", params: Provider, body: z.object({ config: z.record(z.string().max(4000)) }),
    handler: async ({ p, params, body, actor, requestId }) => {
      if (p.applicationIds !== null) return fail(403, "forbidden", "tokens with an application allow-list cannot manage tenant integrations");
      const now = ctx.now();
      let config = body.config;
      let verified: string | null = null;
      const external = isExternalProvider(params.provider);
      if (isExternalProvider(params.provider)) {
        const parsed = parseExternalConfig(params.provider, body.config);
        if (!parsed.ok) return parsed;
        if (parsed.value.applicationId && !(await getApp(ctx.db, p, parsed.value.applicationId)).ok) return notFound("application");
        config = parsed.value;
        const probe = await probeExternalConfig(ctx, params.provider, config);
        if (!probe.ok) return probe;
        verified = probe.value.detail;
      }
      if (params.provider === "github" && config.token && config.repository) {
        const repo = parseRepository(config.repository);
        if (!repo.ok) return fail(400, "validation_failed", "repository must look like owner/name");
        const found = await createGitHubTokenClient({ token: config.token, baseUrl: ctx.config.githubApiUrl, fetch: ctx.externalFetch }).getRepository(repo.value);
        if (!found.ok) return fail(400, "validation_failed", `GitHub refused the token for ${config.repository} (${found.error.code}); check the token and that it includes this repository`);
        verified = `repository ${config.repository} readable`;
      }
      if (params.provider === "slack" && config.botToken) {
        const probe = await probeSlackToken(config.botToken, ctx.externalFetch);
        if (!probe.ok) return fail(400, "validation_failed", `Slack rejected the bot token (${probe.error}); check that it starts with xoxb- and the app is installed`);
        verified = probe.value;
        config = { ...config, lastDeliveryAt: "", lastDeliveryError: "" };
      }
      // Firewall credentials are replaced as a set: merging would keep a team or application binding the caller just dropped.
      await ctx.db.insert(integrations).values({ id: newId("int"), tenantId: p.tenantId, provider: params.provider, connected: true, config, createdAt: now, updatedAt: now }).onConflictDoUpdate({ target: [integrations.tenantId, integrations.provider], set: { connected: true, config: external ? config : sql`${integrations.config} || excluded.config`, updatedAt: now } });
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "integration.connect", resourceType: "integration", resourceId: params.provider, requestId, detail: { keys: Object.keys(body.config) } });
      return ok({ body: { provider: params.provider, connected: true, verified } });
    },
  });
  route({ method: "DELETE", path: "/v1/integrations/:provider", auth: "user", scope: "integrations:write", summary: "Disconnect an integration", params: Provider, handler: async ({ p, params, actor, requestId }) => {
    if (p.applicationIds !== null) return fail(403, "forbidden", "tokens with an application allow-list cannot manage tenant integrations");
    await ctx.db.update(integrations).set({ connected: false, config: {}, updatedAt: ctx.now() }).where(and(eq(integrations.tenantId, p.tenantId), eq(integrations.provider, params.provider)));
    await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "integration.disconnect", resourceType: "integration", resourceId: params.provider, requestId });
    return ok({ status: 204 });
  } });
  route({ method: "GET", path: "/v1/integrations/:provider/status", auth: "user", scope: "read", summary: "Status of one integration", params: Provider, handler: async ({ p, params }) => {
    if (params.provider === "slack") {
      const s = await slackSettings(ctx.db, p.tenantId);
      return ok({ body: { provider: "slack", connected: true, mode: s.mode, lastDelivery: s.lastDelivery, detail: s.mode === "local-outbox" ? "No bot token configured: messages are captured locally." : s.lastDelivery?.error ? `Last post to ${s.channel} failed: ${s.lastDelivery.error}` : `Posting to ${s.channel}` } });
    }
    if (isExternalProvider(params.provider)) return ok({ body: { provider: params.provider, ...(await externalFor(p))[params.provider] } });
    return ok({ body: { provider: params.provider, connected: await isConnected(p.tenantId, params.provider) } });
  } });
}
