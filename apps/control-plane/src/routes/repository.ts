import { newId } from "@immune/db";
import { dependencies, inventoryImports } from "@immune/db/schema";
import { ok } from "@immune/shared-types";
import { z } from "zod";
import { audit, type Ctx, fail, getApp } from "../core";
import type { RouteFn } from "../http";
import { repositoryFor } from "../services/exposure-response";
import { auditIngest, ingestAdvisories, matchApplicationExposures } from "../services/vulnerabilities";
import { parseInventory } from "./apps";

const NPM_LOCK = "package-lock.json";

export function repositoryRoutes(route: RouteFn, ctx: Ctx): void {
  route({
    method: "POST", path: "/v1/applications/:id/repository/sync", auth: "user", scope: "integrations:write", summary: "Read the lockfile of the connected repository, refresh advisories for it and match exposures",
    params: z.object({ id: z.string().max(128) }),
    handler: async ({ p, params, actor, requestId }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      const link = await repositoryFor(ctx, p.tenantId, params.id);
      if (!link) return fail(409, "conflict", "no repository is connected for this application");
      const repository = await link.client.getRepository(link.repo);
      if (!repository.ok) return fail(502, "upstream_failed", `GitHub refused the repository read (${repository.error.code})`);
      const lock = await link.client.getFile(link.repo, NPM_LOCK, repository.value.defaultBranch);
      if (!lock.ok) return lock.error.code === "not-found" ? fail(422, "validation_failed", `the repository has no ${NPM_LOCK} at its root`) : fail(502, "upstream_failed", `GitHub refused the lockfile read (${lock.error.code})`);
      const parsed = parseInventory("package-lock", lock.value.content);
      if (!parsed) return fail(422, "validation_failed", `${NPM_LOCK} is not a valid npm lockfile`);
      const now = ctx.now();
      const unique = [...new Map(parsed.deps.filter((d) => d.name.length <= 214 && d.version.length <= 64).map((d) => [`${d.name}@${d.version}`, d])).values()].slice(0, 20_000);
      for (let i = 0; i < unique.length; i += 500) {
        await ctx.db.insert(dependencies).values(unique.slice(i, i + 500).map((d) => ({ id: newId("dpn"), tenantId: p.tenantId, applicationId: params.id, name: d.name, version: d.version, direct: d.direct, source: parsed.source, firstSeenAt: now, lastSeenAt: now }))).onConflictDoUpdate({ target: [dependencies.applicationId, dependencies.name, dependencies.version, dependencies.source], set: { lastSeenAt: now } });
      }
      await ctx.db.insert(inventoryImports).values({ id: newId("inv"), tenantId: p.tenantId, applicationId: params.id, format: "package-lock", source: parsed.source, imported: unique.length, createdAt: now });
      await audit(ctx, ctx.db, { tenantId: p.tenantId, actor, action: "inventory.import", resourceType: "application", resourceId: params.id, applicationId: params.id, requestId, detail: { format: "package-lock", imported: unique.length, repository: `${link.repo.owner}/${link.repo.repo}`, ref: repository.value.defaultBranch } });
      const advisories = await ingestAdvisories(ctx, "osv", undefined, p.tenantId);
      await auditIngest(ctx, p.tenantId, actor, advisories, requestId);
      const exposuresCreated = await matchApplicationExposures(ctx, p.tenantId, params.id);
      return ok({ body: { repository: `${link.repo.owner}/${link.repo.repo}`, ref: repository.value.defaultBranch, imported: unique.length, advisories: { ingested: advisories.ingested, updated: advisories.updated, engine: advisories.engine }, exposuresCreated } });
    },
  });
}
