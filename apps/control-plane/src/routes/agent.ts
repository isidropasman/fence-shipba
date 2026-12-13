import { newId } from "@immune/db";
import { actors, agents, behavioralEvents, dependencies, deployments, endpoints, enforcementRecords, incidents, organizations, sessions } from "@immune/db/schema";
import { AgentHeartbeatSchema, AgentRegisterRequestSchema, type AgentRegisterResponse, BundleAckSchema, type EnforcementRecord, ok, type TelemetryBatch, TelemetryBatchSchema } from "@immune/shared-types";
import { and, eq, inArray, sql } from "drizzle-orm";
import { z } from "zod";
import { type AgentPrincipal, audit, count, type Ctx, lockApp, notFound, type R } from "../core";
import type { RouteFn } from "../http";
import { cutBundle, latestBundle, recordReceipt, signedOf, trustedKeys } from "../services/bundles";
import { raiseOrFold, type Signal } from "../services/incidents";
import { loadPolicy } from "../services/policies";
import { reconcileQuarantines } from "../services/quarantines";
import { matchApplicationExposures } from "../services/vulnerabilities";

const BLOCKING = new Set(["deny", "quarantine", "restrict-session", "require-step-up-auth", "rate-limit"]);
const chunk = <T>(xs: T[], n: number): T[][] => Array.from({ length: Math.ceil(xs.length / n) }, (_, i) => xs.slice(i * n, i * n + n));

async function agentOf(ctx: Ctx, p: AgentPrincipal, agentId: string, applicationId: string): Promise<R<typeof agents.$inferSelect>> {
  if (applicationId !== p.applicationId) return notFound("application");
  const [row] = await ctx.db.select().from(agents).where(and(eq(agents.id, agentId), eq(agents.tenantId, p.tenantId), eq(agents.applicationId, p.applicationId))).limit(1);
  return row ? ok(row) : notFound("agent");
}

export function agentRoutes(route: RouteFn, ctx: Ctx): void {
  route({
    method: "POST",
    path: "/v1/agents/register",
    auth: "agent",
    summary: "Register a runtime agent, its deployment and runtime inventory",
    body: AgentRegisterRequestSchema,
    handler: async ({ p, body, actor, requestId }) => {
      if (body.applicationId !== p.applicationId) return notFound("application");
      const now = ctx.now();
      const out = await ctx.db.transaction(async (tx) => {
        const app = await lockApp(tx, p.tenantId, p.applicationId);
        if (!app) return null;
        const externalId = body.deploymentId ?? "default";
        const [deployment] = await tx
          .insert(deployments)
          .values({ id: newId("dep"), tenantId: p.tenantId, applicationId: p.applicationId, externalId, appVersion: body.appVersion ?? null, gitCommit: body.gitCommit ?? null, containerImage: body.containerImage ?? null, firstSeenAt: now, lastSeenAt: now })
          .onConflictDoUpdate({ target: [deployments.applicationId, deployments.externalId], set: { lastSeenAt: now, appVersion: body.appVersion ?? null, gitCommit: body.gitCommit ?? null, containerImage: body.containerImage ?? null } })
          .returning();
        if (!deployment) throw new Error("deployment upsert returned no row");
        const info = { agentVersion: body.agentVersion, runtime: body.runtime, moduleSystem: body.moduleSystem, frameworks: body.frameworks, capabilities: body.capabilities, unsupported: body.unsupported };
        const [agent] = await tx
          .insert(agents)
          .values({ id: newId("agt"), tenantId: p.tenantId, applicationId: p.applicationId, deploymentId: deployment.id, instanceId: body.instanceId, info, registeredAt: now, lastSeenAt: now })
          .onConflictDoUpdate({ target: [agents.applicationId, agents.instanceId], set: { deploymentId: deployment.id, info, lastSeenAt: now } })
          .returning();
        if (!agent) throw new Error("agent upsert returned no row");
        const unique = new Map(body.dependencies.map((d) => [`${d.name}@${d.version}@${d.source}`, d]));
        // The runtime itself is inventory: exposure matching for runtime advisories (CVE-2019-15605 and friends)
        // needs a matchable row, not just the informational blob in agents.info. Agents cannot preload on every
        // runtime they report, so this row may be the only record the deployment exists.
        const runtimeVersion = body.runtime.version.replace(/^v/, "");
        unique.set(`runtime:${runtimeVersion}@runtime`, {
          name: body.runtime.name,
          version: runtimeVersion,
          ecosystem: "runtime",
          source: "runtime",
        });
        for (const part of chunk([...unique.values()], 500)) {
          await tx
            .insert(dependencies)
            .values(part.map((d) => ({ id: newId("dpn"), tenantId: p.tenantId, applicationId: p.applicationId, deploymentId: deployment.id, name: d.name, version: d.version, ecosystem: d.ecosystem, direct: d.direct ?? null, source: d.source, firstSeenAt: now, lastSeenAt: now })))
            .onConflictDoUpdate({ target: [dependencies.applicationId, dependencies.name, dependencies.version, dependencies.source], set: { lastSeenAt: now, deploymentId: deployment.id } });
        }
        if (app.bundleRevision === 0) await cutBundle(ctx, tx, p.tenantId, p.applicationId, "initial bundle");
        const [org] = await tx.select({ pseudonymKey: organizations.pseudonymKey }).from(organizations).where(eq(organizations.id, p.tenantId)).limit(1);
        if (!org) throw new Error("agent key points at a missing organization");
        await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "agent.register", resourceType: "agent", resourceId: agent.id, applicationId: p.applicationId, requestId, detail: { instanceId: body.instanceId, agentVersion: body.agentVersion, dependencies: unique.size, deployment: externalId } });
        const response: AgentRegisterResponse = { agentId: agent.id, tenantId: p.tenantId, pollIntervalMs: 5000, telemetryFlushMs: 5000, heartbeatMs: 15_000, pseudonymKey: org.pseudonymKey, trustedKeys: await trustedKeys(tx, now) };
        return { response, agentId: agent.id };
      });
      if (!out) return notFound("application");
      count(ctx, "immune_agent_registrations_total");
      ctx.events.publish({ type: "agent.registered", tenantId: p.tenantId, applicationId: p.applicationId, data: { agentId: out.agentId, instanceId: body.instanceId } });
      // Exposure matching depends on an optional engine and must never delay or fail agent start-up.
      matchApplicationExposures(ctx, p.tenantId, p.applicationId).catch((e: unknown) => ctx.log.warn({ err: e }, "exposure matching after register failed"));
      return ok({ body: out.response });
    },
  });

  route({
    method: "GET",
    path: "/v1/policy-bundles/current",
    auth: "agent",
    summary: "Fetch the newest signed bundle (204 when nothing newer)",
    query: z.object({ applicationId: z.string(), after: z.coerce.number().int().min(0).default(0), agentId: z.string().optional() }),
    handler: async ({ p, query }) => {
      if (query.applicationId !== p.applicationId) return notFound("application");
      let bundle = await latestBundle(ctx.db, p.tenantId, p.applicationId, 0);
      // Re-issue before expiry so a healthy agent never reports a stale bundle just because nothing changed.
      if (!bundle || bundle.expiresAt - ctx.now() < (ctx.config.bundleTtlSeconds * 1000) / 2) {
        await ctx.db.transaction((tx) => cutBundle(ctx, tx, p.tenantId, p.applicationId, bundle ? "scheduled re-issue" : "initial bundle"));
        bundle = await latestBundle(ctx.db, p.tenantId, p.applicationId, 0);
      }
      if (!bundle || bundle.revision <= query.after) return ok({ status: 204 });
      if (query.agentId) {
        const agent = await agentOf(ctx, p, query.agentId, query.applicationId);
        if (agent.ok) await recordReceipt(ctx.db, { tenantId: p.tenantId, applicationId: p.applicationId, revision: bundle.revision, agentId: agent.value.id, status: "distributed", at: ctx.now() });
      }
      count(ctx, "immune_bundles_served_total");
      return ok({ body: signedOf(bundle) });
    },
  });

  route({
    method: "POST",
    path: "/v1/policy-bundles/ack",
    auth: "agent",
    summary: "Report per-agent bundle state (received / active / enforcement-verified / rejected)",
    body: BundleAckSchema,
    handler: async ({ p, body, actor }) => {
      const agent = await agentOf(ctx, p, body.agentId, body.applicationId);
      if (!agent.ok) return agent;
      const bundle = await latestBundle(ctx.db, p.tenantId, p.applicationId, body.revision - 1);
      if (!bundle || body.revision > bundle.revision) return notFound("bundle revision");
      const now = ctx.now();
      await ctx.db.transaction(async (tx) => {
        await recordReceipt(tx, { tenantId: p.tenantId, applicationId: p.applicationId, revision: body.revision, agentId: body.agentId, status: body.status, reason: body.reason, at: now });
        const active = body.status === "active" || body.status === "enforcement-verified";
        await tx
          .update(agents)
          .set({ lastSeenAt: now, ...(active ? { activeBundleRevision: sql`greatest(${agents.activeBundleRevision}, ${body.revision})` } : {}) })
          .where(eq(agents.id, body.agentId));
        if (body.status === "rejected") await audit(ctx, tx, { tenantId: p.tenantId, actor, action: "bundle.rejected", resourceType: "bundle", resourceId: String(body.revision), applicationId: p.applicationId, outcome: "failed", detail: { agentId: body.agentId, reason: body.reason ?? null } });
        await reconcileQuarantines(ctx, tx, p.tenantId, p.applicationId, actor);
      });
      ctx.events.publish({ type: "bundle.ack", tenantId: p.tenantId, applicationId: p.applicationId, data: { revision: body.revision, agentId: body.agentId, status: body.status } });
      return ok({ status: 204 });
    },
  });

  route({
    method: "POST",
    path: "/v1/agents/heartbeat",
    auth: "agent",
    summary: "Agent liveness and health counters",
    body: AgentHeartbeatSchema,
    handler: async ({ p, body, actor }) => {
      const agent = await agentOf(ctx, p, body.agentId, body.applicationId);
      if (!agent.ok) return agent;
      const now = ctx.now();
      await ctx.db.transaction(async (tx) => {
        await tx
          .update(agents)
          .set({ lastSeenAt: now, activeBundleRevision: body.activeBundleRevision, bundleStale: body.bundleStale, queueDepth: body.queueDepth, droppedEventsTotal: body.droppedEventsTotal, evalP50Us: body.evalP50Us ?? null, evalP99Us: body.evalP99Us ?? null, protectionPaused: body.protectionPaused })
          .where(eq(agents.id, body.agentId));
        await reconcileQuarantines(ctx, tx, p.tenantId, p.applicationId, actor);
      });
      return ok({ status: 204 });
    },
  });

  route({
    method: "POST",
    path: "/v1/telemetry",
    auth: "agent",
    summary: "Ingest behavioral events, enforcement records, endpoint discovery and drop counters",
    body: TelemetryBatchSchema,
    handler: async ({ p, body, actor }) => {
      const agent = await agentOf(ctx, p, body.agentId, body.applicationId);
      if (!agent.ok) return agent;
      const now = ctx.now();
      const expiresAt = now + ctx.config.eventsRetentionDays * 86_400_000;
      const { tenantId, applicationId } = p;
      const blockedRequests = new Set(body.enforcement.filter((r) => r.enforced && BLOCKING.has(r.action)).map((r) => r.requestId));

      for (const part of chunk(body.events, 500)) {
        await ctx.db.insert(behavioralEvents).values(
          part.map((e) => ({ tenantId, applicationId, ts: e.timestamp, sessionId: e.sessionId ?? null, userId: e.userId ?? null, origin: "runtime" as const, event: { ...e, tenantId, applicationId, ...(blockedRequests.has(e.requestId) ? { blocked: true } : {}) }, expiresAt })),
        );
      }
      for (const part of chunk(body.enforcement, 500)) {
        await ctx.db.insert(enforcementRecords).values(
          part.map((r) => ({ tenantId, applicationId, agentId: body.agentId, ts: r.timestamp, policyId: r.policyId, policyRevision: r.policyRevision, mode: r.mode, enforced: r.enforced, action: r.action, sessionId: r.sessionId ?? null, requestId: r.requestId, record: r, expiresAt })),
        );
      }

      // The per-request schema cap does not bound what accumulates on the row across batches, and the header is
      // chosen by whoever calls the endpoint: without normalising and ranking, eight junk values (or eight multipart
      // boundaries) would fill the row and hide that the endpoint takes JSON.
      const MAX_ENDPOINT_CONTENT_TYPES = 8;
      const BODY_FORMATS = ["application/json", "application/x-www-form-urlencoded", "multipart/form-data", "text/plain", "application/xml", "text/xml"];
      const mediaType = (raw: string): string | undefined => {
        const type = (raw.split(";")[0] ?? "").trim().toLowerCase();
        return /^[a-z0-9!#$&^_.+-]{1,40}\/[a-z0-9!#$&^_.+-]{1,60}$/.test(type) ? type : undefined;
      };
      const ranked = (types: string[]): string[] => {
        const unique = [...new Set(types.map(mediaType).filter((t): t is string => t !== undefined))];
        return [...unique.filter((t) => BODY_FORMATS.includes(t)), ...unique.filter((t) => !BODY_FORMATS.includes(t))].slice(0, MAX_ENDPOINT_CONTENT_TYPES);
      };
      const bodyFormatList = sql.raw(BODY_FORMATS.map((t) => `'${t}'`).join(", "));
      const seenEndpoints = new Map<string, { method: string; route: string; count: number; contentTypes: string[] }>();
      const addEndpoint = (method: string, route: string, n: number, contentTypes: string[] = []) => {
        const key = `${method} ${route}`;
        const cur = seenEndpoints.get(key);
        if (cur) {
          cur.count += n;
          cur.contentTypes = ranked([...cur.contentTypes, ...contentTypes]);
        } else seenEndpoints.set(key, { method: method.slice(0, 16), route: route.slice(0, 512), count: n, contentTypes: ranked(contentTypes) });
      };
      if (body.endpoints) for (const e of body.endpoints) addEndpoint(e.method, e.route, e.count, e.contentTypes);
      else for (const e of body.events) addEndpoint(e.method, e.normalizedRoute, 1);
      for (const part of chunk([...seenEndpoints.values()], 500)) {
        await ctx.db
          .insert(endpoints)
          .values(part.map((e) => ({ id: newId("ep"), tenantId, applicationId, method: e.method, route: e.route, hits: e.count, contentTypes: e.contentTypes, firstSeenAt: now, lastSeenAt: now })))
          .onConflictDoUpdate({
            target: [endpoints.applicationId, endpoints.method, endpoints.route],
            set: { hits: sql`${endpoints.hits} + excluded.hits`, contentTypes: sql`(select coalesce(jsonb_agg(g.t order by g.known desc, g.o), '[]'::jsonb) from (select e.t, min(e.o) as o, (e.t #>> '{}') in (${bodyFormatList}) as known from jsonb_array_elements("endpoints"."content_types" || excluded.content_types) with ordinality as e(t, o) group by e.t order by known desc, o limit ${MAX_ENDPOINT_CONTENT_TYPES}) g)`, lastSeenAt: now },
          });
      }

      interface SessionAgg { userId: string | null; role: string | null; events: number; blocked: number; first: number; last: number; risk?: { level: string; score: number; signals: string[] } }
      const sessionAgg = new Map<string, SessionAgg>();
      const actorAgg = new Map<string, { role: string | null; actorType: string | null; events: number; first: number; last: number }>();
      const touch = (sessionId: string, ts: number, userId?: string, role?: string): SessionAgg => {
        const cur = sessionAgg.get(sessionId) ?? { userId: null, role: null, events: 0, blocked: 0, first: ts, last: ts };
        cur.userId ??= userId ?? null;
        cur.role ??= role ?? null;
        cur.first = Math.min(cur.first, ts);
        cur.last = Math.max(cur.last, ts);
        sessionAgg.set(sessionId, cur);
        return cur;
      };
      for (const e of body.events) {
        if (e.sessionId) {
          const s = touch(e.sessionId, e.timestamp, e.userId, e.role);
          s.events++;
          // Plain events are the only trace of an attack no policy matched: their local risk
          // reading (heuristics or baseline scorer) must reach the sessions table too.
          if (e.riskLevel) s.risk = { level: e.riskLevel, score: e.riskScore ?? 0, signals: e.riskSignals ?? [] };
        }
        if (e.userId) {
          const a = actorAgg.get(e.userId) ?? { role: e.role ?? null, actorType: e.actorType ?? null, events: 0, first: e.timestamp, last: e.timestamp };
          a.events++;
          a.last = Math.max(a.last, e.timestamp);
          actorAgg.set(e.userId, a);
        }
      }
      for (const r of body.enforcement) {
        if (!r.sessionId) continue;
        const s = touch(r.sessionId, r.timestamp, r.userId, r.role);
        if (r.enforced && BLOCKING.has(r.action)) s.blocked++;
        if (r.riskLevel) s.risk = { level: r.riskLevel, score: r.riskScore ?? 0, signals: r.riskSignals ?? [] };
      }
      for (const part of chunk([...sessionAgg.entries()], 500)) {
        await ctx.db
          .insert(sessions)
          .values(part.map(([sessionId, s]) => ({ id: newId("ses"), tenantId, applicationId, sessionId, userId: s.userId, role: s.role, riskLevel: s.risk?.level ?? "none", riskScore: s.risk?.score ?? 0, signals: s.risk?.signals ?? [], eventCount: s.events, blockedCount: s.blocked, firstSeenAt: s.first, lastSeenAt: s.last })))
          .onConflictDoUpdate({
            target: [sessions.applicationId, sessions.sessionId],
            set: {
              eventCount: sql`${sessions.eventCount} + excluded.event_count`,
              blockedCount: sql`${sessions.blockedCount} + excluded.blocked_count`,
              lastSeenAt: sql`greatest(${sessions.lastSeenAt}, excluded.last_seen_at)`,
              userId: sql`coalesce(${sessions.userId}, excluded.user_id)`,
              role: sql`coalesce(${sessions.role}, excluded.role)`,
              // A batch without a risk reading must not reset what an earlier batch reported.
              riskLevel: sql`case when excluded.risk_level = 'none' and excluded.risk_score = 0 then ${sessions.riskLevel} else excluded.risk_level end`,
              riskScore: sql`case when excluded.risk_level = 'none' and excluded.risk_score = 0 then ${sessions.riskScore} else excluded.risk_score end`,
              signals: sql`case when excluded.risk_level = 'none' and excluded.risk_score = 0 then ${sessions.signals} else excluded.signals end`,
            },
          });
      }
      for (const part of chunk([...actorAgg.entries()], 500)) {
        await ctx.db
          .insert(actors)
          .values(part.map(([pseudonym, a]) => ({ id: newId("act"), tenantId, applicationId, pseudonym, role: a.role, actorType: a.actorType, eventCount: a.events, firstSeenAt: a.first, lastSeenAt: a.last })))
          .onConflictDoUpdate({ target: [actors.applicationId, actors.pseudonym], set: { eventCount: sql`${actors.eventCount} + excluded.event_count`, lastSeenAt: sql`greatest(${actors.lastSeenAt}, excluded.last_seen_at)` } });
      }

      await ctx.db
        .update(agents)
        .set({ lastSeenAt: now, droppedEventsTotal: sql`${agents.droppedEventsTotal} + ${body.droppedEvents}` })
        .where(eq(agents.id, body.agentId));
      count(ctx, "immune_telemetry_events_total", body.events.length);
      count(ctx, "immune_telemetry_enforcement_total", body.enforcement.length);
      count(ctx, "immune_telemetry_dropped_events_total", body.droppedEvents);

      const signals = detect(tenantId, applicationId, body.enforcement, body.events);
      // An agent key speaks for one application: a record can only fold into an incident of that application.
      const claimed = [...new Set(signals.flatMap((s) => (s.incidentId ? [s.incidentId] : [])))];
      const own = new Set(claimed.length === 0 ? [] : (await ctx.db.select({ id: incidents.id }).from(incidents).where(and(eq(incidents.tenantId, tenantId), eq(incidents.applicationId, applicationId), inArray(incidents.id, claimed)))).map((r) => r.id));
      for (const signal of signals) {
        if (signal.incidentId && !own.has(signal.incidentId)) signal.incidentId = undefined;
        // A block by a vulnerability mitigation is an incident about that vulnerability: remediation needs the link.
        const policyId = signal.detectionSource === "runtime-policy" ? signal.activePolicyIds?.[0] : undefined;
        const policy = policyId ? await loadPolicy(ctx.db, tenantId, policyId) : null;
        if (policy?.category === "global-vulnerability" && policy.source.kind === "global-intelligence" && policy.source.ref) signal.vulnerabilityId = policy.source.ref;
        await raiseOrFold(ctx, ctx.db, signal, actor);
      }
      for (const r of body.enforcement.filter((x) => x.enforced).slice(0, 50)) ctx.events.publish({ type: "enforcement", tenantId, applicationId, at: r.timestamp, data: { ...r, agentId: body.agentId } });

      return ok({ status: 202, body: { accepted: { events: body.events.length, enforcement: body.enforcement.length, endpoints: seenEndpoints.size }, droppedEvents: body.droppedEvents } });
    },
  });
}

/** Fields every behavioral read shares, so records and plain events fold into the same signals. */
interface BehavioralRead {
  method: string;
  normalizedRoute: string;
  sessionId?: string;
  riskLevel?: string;
  riskScore?: number;
  riskSignals?: string[];
}

/** Groups a batch into at most one signal per dedup key: incidents are per cause, never per request. */
export function detect(tenantId: string, applicationId: string, records: readonly EnforcementRecord[], events: readonly TelemetryBatch["events"][number][] = []): Signal[] {
  const byKey = new Map<string, Signal>();
  const add = (key: string, r: BehavioralRead, init: () => Signal) => {
    const s = byKey.get(key) ?? init();
    if (byKey.has(key)) s.count++;
    const eps = s.affectedEndpoints ?? [];
    if (eps.length < 50 && !eps.some((e) => e.method === r.method && e.route === r.normalizedRoute)) eps.push({ method: r.method, route: r.normalizedRoute });
    s.affectedEndpoints = eps;
    if (r.sessionId && (s.affectedSessions?.length ?? 0) < 50) s.affectedSessions = [...new Set([...(s.affectedSessions ?? []), r.sessionId])];
    if (r.riskSignals) s.behavioralDeviations = [...new Set([...(s.behavioralDeviations ?? []), ...r.riskSignals])].slice(0, 50);
    byKey.set(key, s);
  };
  const behavioral = (key: string, r: BehavioralRead, impact: string) =>
    add(key, r, () => ({
      tenantId,
      applicationId,
      dedupKey: key,
      title: `Session ${r.sessionId?.slice(0, 12)} reached high behavioral risk`,
      severity: "high",
      confidence: Math.min(1, Math.max(0.3, (r.riskScore ?? 70) / 100)),
      detectionSource: "behavioral",
      potentialImpact: impact,
      uncertainties: ["Behavioral deviation is statistical evidence, not proof of compromise."],
      count: 1,
      summary: `Session risk high (score ${r.riskScore ?? "n/a"}) on ${r.method} ${r.normalizedRoute}`,
    }));
  for (const r of records) {
    if (r.enforced && r.mode === "enforce" && BLOCKING.has(r.action) && r.category !== "endpoint-quarantine") {
      add(`runtime-policy:${applicationId}:${r.policyId}`, r, () => ({
        tenantId,
        applicationId,
        dedupKey: `runtime-policy:${applicationId}:${r.policyId}`,
        incidentId: r.incidentId,
        title: `Policy ${r.policyId} is blocking requests (${r.action})`,
        severity: r.action === "deny" || r.action === "quarantine" ? "high" : "medium",
        confidence: 0.7,
        detectionSource: "runtime-policy",
        potentialImpact: `Requests matching policy ${r.policyId} (${r.category}) were ${r.action === "deny" ? "denied" : `handled with ${r.action}`}; the matched behavior may be an attack or a false positive.`,
        activePolicyIds: [r.policyId],
        uncertainties: ["Whether the blocked requests were malicious has not been established."],
        count: 1,
        summary: `Enforced ${r.action} by policy ${r.policyId} on ${r.method} ${r.normalizedRoute}`,
      }));
    }
    if (r.riskLevel === "high" && r.sessionId) {
      behavioral(`behavioral:${applicationId}:${r.sessionId}`, r, "An authenticated session deviates strongly from the approved behavioral baseline; possible account takeover or abuse.");
    }
  }
  // A high-risk event without any enforcement record is an attack no policy matched yet; the
  // incident is the only place it becomes visible.
  for (const e of events) {
    if (e.riskLevel === "high" && e.sessionId) {
      behavioral(`behavioral:${applicationId}:${e.sessionId}`, e, "A session reached high risk from local agent heuristics (for example repeated authentication failures) without any policy matching the traffic; possible credential attack or abuse.");
    }
  }
  return [...byKey.values()];
}
