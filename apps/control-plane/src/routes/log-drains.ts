import { logDrainProposals, logDrains, policies } from "@immune/db/schema";
import { DRAIN_SIGNATURE_HEADER } from "@immune/log-drain/signature";
import { ok } from "@immune/shared-types";
import { and, desc, eq, isNull } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { appScope, audit, canSeeApp, count, type Ctx, getApp, notFound, type UserPrincipal } from "../core";
import { type RegisteredRoute, type RouteFn, sendError } from "../http";
import { codeProposalRows } from "../services/code-inventory";
import { edgeCoverage } from "../services/edge-coverage";
import { externalStates } from "../services/external-enforcement";
import { authenticateDrain, createDrain, drainView, ingestOriginBatch, ingestUrlOf, ingestVercelBatch, type PushProvider } from "../services/log-drains";
import { emptyFunnel, funnelView, restoreFunnel } from "../services/log-funnel";
import { policyOf } from "../services/policies";

const INGEST_PATH = "/v1/integrations/vercel/log-drain/:drainId";
export const LOG_DRAIN_INGEST_ROUTE: RegisteredRoute = { method: "POST", path: INGEST_PATH, auth: "public", summary: "Vercel log drain ingest (authenticated by x-vercel-signature over the raw body)" };
const ORIGIN_INGEST_PATH = "/v1/integrations/origin/log-drain/:drainId";
export const ORIGIN_LOG_DRAIN_INGEST_ROUTE: RegisteredRoute = { method: "POST", path: ORIGIN_INGEST_PATH, auth: "public", summary: "Origin access log ingest (authenticated by x-vercel-signature over the raw body)" };

/** Removal and funnel readout are the same for a pushed drain and a pulled source; only the provider and the path differ. */
export function logSourceItemRoutes(route: RouteFn, ctx: Ctx, provider: PushProvider | "datadog", path: string, what: "log drain" | "log source"): void {
  const Params = z.object({ id: z.string().max(128) });
  const visible = (p: UserPrincipal, id: string) => and(eq(logDrains.id, id), eq(logDrains.tenantId, p.tenantId), eq(logDrains.provider, provider), isNull(logDrains.deletedAt));

  route({
    method: "DELETE", path, auth: "user", scope: "integrations:write", summary: `Remove a ${what} (its ${provider !== "datadog" ? "secret stops being accepted" : "keys are erased and it is no longer pulled"})`, params: Params,
    handler: async ({ p, params, actor, requestId }) => {
      const [row] = await ctx.db.select({ applicationId: logDrains.applicationId }).from(logDrains).where(visible(p, params.id)).limit(1);
      if (!row || !canSeeApp(p, row.applicationId)) return notFound(what);
      await ctx.db.update(logDrains).set({ deletedAt: ctx.now(), secret: "", credentials: null, detectorState: null, funnelState: null, pullState: null, nextPullAt: null, windowStart: null }).where(and(eq(logDrains.id, params.id), eq(logDrains.tenantId, p.tenantId)));
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: provider !== "datadog" ? "log-drain.delete" : "log-source.delete", resourceType: provider !== "datadog" ? "log-drain" : "log-source", resourceId: params.id, applicationId: row.applicationId, requestId });
      return ok({ status: 204 });
    },
  });

  route({
    method: "GET", path: `${path}/funnel`, auth: "user", scope: "read", summary: `How the traffic funnel classified what this ${what} delivered: cumulative, per window, and the last requests sent to review`, params: Params,
    query: z.object({ limit: z.coerce.number().int().min(1).max(50).default(20) }),
    handler: async ({ p, params, query }) => {
      const [row] = await ctx.db.select({ applicationId: logDrains.applicationId, funnelState: logDrains.funnelState }).from(logDrains).where(visible(p, params.id)).limit(1);
      if (!row || !canSeeApp(p, row.applicationId)) return notFound(what);
      const runtime = restoreFunnel(row.funnelState);
      return ok({ body: { drainId: params.id, applicationId: row.applicationId, provider, readable: runtime !== null, ...funnelView(provider, runtime ?? emptyFunnel(), query.limit) } });
    },
  });

  route({
    method: "GET", path: `${path}/edge-gaps`, auth: "user", scope: "read", summary: `What reached the application behind its external edge although it is attack-shaped, per cluster, with the rule that would close it (only for a ${what} written behind an edge)`, params: Params,
    handler: async ({ p, params }) => {
      const [row] = await ctx.db.select({ applicationId: logDrains.applicationId, funnelState: logDrains.funnelState }).from(logDrains).where(visible(p, params.id)).limit(1);
      if (!row || !canSeeApp(p, row.applicationId)) return notFound(what);
      const runtime = restoreFunnel(row.funnelState);
      const { rows } = await codeProposalRows(ctx, p.tenantId, row.applicationId, 500);
      return ok({ body: { drainId: params.id, applicationId: row.applicationId, provider, readable: runtime !== null, ...edgeCoverage(provider, runtime ?? emptyFunnel(), rows) } });
    },
  });
}

export function logDrainRoutes(route: RouteFn, ctx: Ctx): void {
  route({
    method: "POST", path: "/v1/integrations/vercel/log-drains", auth: "user", scope: "integrations:write", summary: "Register a Vercel log drain (ingest URL and secret are shown once)",
    body: z
      .object({
        applicationId: z.string().max(128),
        label: z.string().min(1).max(120).default("Vercel log drain"),
        secret: z.string().min(16).max(256).optional(),
        detector: z.object({ windowSeconds: z.number().int().min(10).max(3600).optional(), proposeKinds: z.array(z.enum(["country", "cidr", "user-agent"])).min(1).max(3).optional(), autoSubmit: z.boolean().optional() }).strict().default({}),
      })
      .strict(),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const { row, secret } = await createDrain(ctx, { tenantId: p.tenantId, applicationId: body.applicationId, label: body.label, secret: body.secret, settings: body.detector, actor, requestId });
      return ok({ status: 201, body: { drain: drainView(ctx, row), ingestUrl: ingestUrlOf(ctx, row.id), secret, signatureHeader: DRAIN_SIGNATURE_HEADER } });
    },
  });

  route({
    method: "GET", path: "/v1/integrations/vercel/log-drains", auth: "user", scope: "read", summary: "Log drains with ingest counters (never the secret)",
    query: z.object({ applicationId: z.string().optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, logDrains.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(logDrains).where(and(eq(logDrains.tenantId, p.tenantId), eq(logDrains.provider, "vercel"), isNull(logDrains.deletedAt), scope.value)).orderBy(desc(logDrains.createdAt), desc(logDrains.id)).limit(200);
      return ok({ body: { items: rows.map((r) => drainView(ctx, r)) } });
    },
  });

  logSourceItemRoutes(route, ctx, "vercel", "/v1/integrations/vercel/log-drains/:id", "log drain");

  route({
    method: "GET", path: "/v1/integrations/vercel/log-drains/proposals", auth: "user", scope: "read", summary: "Origins reported by log drain detectors, with evidence and the policy proposed for each",
    query: z.object({ applicationId: z.string().optional(), limit: z.coerce.number().int().min(1).max(200).default(50) }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, logDrainProposals.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db
        .select({ proposal: logDrainProposals, policy: policies.data })
        .from(logDrainProposals)
        .innerJoin(policies, and(eq(policies.id, logDrainProposals.policyId), eq(policies.tenantId, logDrainProposals.tenantId)))
        .where(and(eq(logDrainProposals.tenantId, p.tenantId), scope.value))
        .orderBy(desc(logDrainProposals.lastSeenAt), desc(logDrainProposals.id))
        .limit(query.limit);
      const external = await externalStates(ctx.db, p.tenantId, rows.map((r) => r.proposal.policyId));
      return ok({
        body: {
          items: rows.map(({ proposal: { tenantId: _tenantId, ...proposal }, policy }) => {
            const full = policyOf({ data: policy });
            return { ...proposal, policy: { id: full.id, title: full.title, status: full.status, mode: full.mode, revision: full.revision, action: full.action, scope: full.scope, conditions: full.conditions ?? null, explanation: full.explanation }, external: external.get(full.id) ?? [] };
          }),
        },
      });
    },
  });
}

/**
 * Registered apart from the typed router: the signature covers the bytes Vercel sent, so this scope
 * replaces every body parser with one that hands the handler the untouched buffer.
 */
export async function registerLogDrainIngest(app: FastifyInstance, ctx: Ctx): Promise<void> {
  const windows = new Map<string, { start: number; n: number }>();
  const retryAfter = (drainId: string): number | null => {
    const now = ctx.now();
    if (windows.size > 50_000) windows.clear();
    const w = windows.get(drainId);
    if (!w || now - w.start >= 60_000) {
      windows.set(drainId, { start: now, n: 1 });
      return null;
    }
    w.n++;
    return w.n > ctx.config.logDrain.maxBatchesPerMinute ? Math.max(1, Math.ceil((w.start + 60_000 - now) / 1000)) : null;
  };

  await app.register(async (scoped) => {
    scoped.removeAllContentTypeParsers();
    scoped.addContentTypeParser("*", { parseAs: "buffer" }, (_req, body, done) => done(null, body));
    const ingest = (path: string, provider: PushProvider) => scoped.post(path, { bodyLimit: ctx.config.logDrain.maxBodyBytes }, async (req, reply) => {
      const params = z.object({ drainId: z.string().max(128) }).safeParse(req.params);
      if (!params.success) return sendError(reply, req.id, { status: 404, code: "not_found", message: "log drain not found" });
      const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      const signature = req.headers[DRAIN_SIGNATURE_HEADER];
      const drain = await authenticateDrain(ctx, params.data.drainId, raw, typeof signature === "string" ? signature : undefined, provider);
      if (!drain.ok) {
        if (drain.error.status === 403) count(ctx, "immune_log_drain_rejected_total");
        return sendError(reply, req.id, drain.error);
      }
      // Counted only after the signature holds, so an unauthenticated caller cannot use up a drain's allowance.
      const wait = retryAfter(drain.value.id);
      if (wait !== null) {
        count(ctx, "immune_rate_limited_total");
        reply.header("retry-after", String(wait));
        return sendError(reply, req.id, { status: 429, code: "rate_limited", message: "log drain rate limit exceeded" });
      }
      const result = await (provider === "origin" ? ingestOriginBatch : ingestVercelBatch)(ctx, drain.value, raw);
      if (!result.ok) return sendError(reply, req.id, result.error);
      count(ctx, "immune_log_drain_entries_total", result.value.accepted);
      return reply.status(202).send(result.value);
    });
    ingest(INGEST_PATH, "vercel");
    ingest(ORIGIN_INGEST_PATH, "origin");
  });
}
