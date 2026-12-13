import { logDrains } from "@immune/db/schema";
import { DRAIN_SIGNATURE_HEADER } from "@immune/log-drain/signature";
import { ok } from "@immune/shared-types";
import { and, desc, eq, isNull } from "drizzle-orm";
import { z } from "zod";
import { appScope, type Ctx, getApp } from "../core";
import type { RouteFn } from "../http";
import { createDrain, drainView, ingestUrlOf } from "../services/log-drains";
import { logSourceItemRoutes } from "./log-drains";

/** The ingest route itself lives next to the Vercel one (routes/log-drains.ts): both need the raw-body scope. */
export function originLogDrainRoutes(route: RouteFn, ctx: Ctx): void {
  route({
    method: "POST", path: "/v1/integrations/origin/log-drains", auth: "user", scope: "integrations:write", summary: "Register a drain for an application's own access log (ingest URL and secret are shown once)",
    body: z
      .object({
        applicationId: z.string().max(128),
        label: z.string().min(1).max(120).default("Origin access log"),
        secret: z.string().min(16).max(256).optional(),
        detector: z.object({ windowSeconds: z.number().int().min(10).max(3600).optional(), proposeKinds: z.array(z.enum(["country", "cidr", "user-agent"])).min(1).max(3).optional(), autoSubmit: z.boolean().optional() }).strict().default({}),
      })
      .strict(),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const { row, secret } = await createDrain(ctx, { tenantId: p.tenantId, applicationId: body.applicationId, provider: "origin", label: body.label, secret: body.secret, settings: body.detector, actor, requestId });
      return ok({ status: 201, body: { drain: drainView(ctx, row), ingestUrl: ingestUrlOf(ctx, row.id, "origin"), secret, signatureHeader: DRAIN_SIGNATURE_HEADER } });
    },
  });

  route({
    method: "GET", path: "/v1/integrations/origin/log-drains", auth: "user", scope: "read", summary: "Origin access log drains with ingest counters (never the secret)",
    query: z.object({ applicationId: z.string().optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, logDrains.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(logDrains).where(and(eq(logDrains.tenantId, p.tenantId), eq(logDrains.provider, "origin"), isNull(logDrains.deletedAt), scope.value)).orderBy(desc(logDrains.createdAt), desc(logDrains.id)).limit(200);
      return ok({ body: { items: rows.map((r) => drainView(ctx, r)) } });
    },
  });

  logSourceItemRoutes(route, ctx, "origin", "/v1/integrations/origin/log-drains/:id", "log drain");
}
