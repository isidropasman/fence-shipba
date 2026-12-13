import { logDrains } from "@immune/db/schema";
import { DATADOG_SITES } from "@immune/log-sources/datadog-site";
import { ok } from "@immune/shared-types";
import { and, desc, eq, isNull } from "drizzle-orm";
import { z } from "zod";
import { appScope, type Ctx, getApp } from "../core";
import type { RouteFn } from "../http";
import { createDatadogSource, probeDatadog, sourceView } from "../services/datadog-sources";
import { logSourceItemRoutes } from "./log-drains";

/** Datadog keys travel in request headers: printable, without whitespace. */
const Key = z.string().min(16).max(256).regex(/^[\x21-\x7e]+$/);

export function logSourceRoutes(route: RouteFn, ctx: Ctx): void {
  route({
    method: "POST", path: "/v1/integrations/datadog/log-sources", auth: "user", scope: "integrations:write", summary: "Register a Datadog log search as a pulled log source (the keys are stored and never shown again)",
    body: z
      .object({
        applicationId: z.string().max(128),
        label: z.string().min(1).max(120).default("Datadog logs"),
        site: z.enum(DATADOG_SITES),
        apiKey: Key,
        applicationKey: Key,
        query: z.string().min(1).max(2000),
        indexes: z.array(z.string().min(1).max(128)).max(20).optional(),
        lookbackMinutes: z.number().int().min(0).max(1440).default(15),
        pullIntervalSeconds: z.number().int().min(15).max(3600).optional(),
        detector: z.object({ windowSeconds: z.number().int().min(10).max(3600).optional(), proposeKinds: z.array(z.enum(["country", "cidr", "user-agent"])).min(1).max(3).optional() }).strict().default({}),
      })
      .strict(),
    handler: async ({ p, body, actor, requestId }) => {
      const app = await getApp(ctx.db, p, body.applicationId);
      if (!app.ok) return app;
      const probe = await probeDatadog(ctx, body);
      if (!probe.ok) return probe;
      const row = await createDatadogSource(ctx, { tenantId: p.tenantId, applicationId: body.applicationId, label: body.label, site: body.site, apiKey: body.apiKey, applicationKey: body.applicationKey, query: body.query, indexes: body.indexes, lookbackMinutes: body.lookbackMinutes, pullIntervalSeconds: body.pullIntervalSeconds, detector: body.detector, actor, requestId });
      return ok({ status: 201, body: { source: sourceView(ctx, row), probe: probe.value } });
    },
  });

  route({
    method: "GET", path: "/v1/integrations/datadog/log-sources", auth: "user", scope: "read", summary: "Datadog log sources with ingest counters and the state of their last pull (never the keys)",
    query: z.object({ applicationId: z.string().optional() }),
    handler: async ({ p, query }) => {
      const scope = appScope(p, logDrains.applicationId, query.applicationId);
      if (!scope.ok) return scope;
      const rows = await ctx.db.select().from(logDrains).where(and(eq(logDrains.tenantId, p.tenantId), eq(logDrains.provider, "datadog"), isNull(logDrains.deletedAt), scope.value)).orderBy(desc(logDrains.createdAt), desc(logDrains.id)).limit(200);
      return ok({ body: { items: rows.map((r) => sourceView(ctx, r)) } });
    },
  });

  logSourceItemRoutes(route, ctx, "datadog", "/v1/integrations/datadog/log-sources/:id", "log source");
}
