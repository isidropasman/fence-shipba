import { CodeInventoryPublishSchema } from "@immune/repo-inventory/contract";
import { ok } from "@immune/shared-types";
import { z } from "zod";
import { type Ctx, getApp, notFound } from "../core";
import type { RouteFn } from "../http";
import { codeInventoryView, codeProposalRows, receiveCodeInventory } from "../services/code-inventory";
import { externalStates } from "../services/external-enforcement";

const Id = z.object({ id: z.string().max(128) });
/** `codeInventoryPath` of `@immune/repo-inventory/contract`, as a route pattern. */
const PATH = "/v1/applications/:id/code-inventory";

export function codeInventoryRoutes(route: RouteFn, ctx: Ctx): void {
  route({
    method: "POST", path: PATH, auth: "agent", summary: "Publish the endpoint manifest of a commit (CI, with the application's agent key)", params: Id,
    // Unknown top-level keys are refused; nested objects are reduced to the contract's keys before anything is stored.
    body: CodeInventoryPublishSchema.strict(),
    bodyLimit: ctx.config.codeInventory.maxBodyBytes,
    handler: async ({ p, params, body, actor, requestId }) => {
      // The key is bound to one application; any other id answers like an application that does not exist.
      if (p.applicationId !== params.id) return notFound("application");
      const received = await receiveCodeInventory(ctx, { tenantId: p.tenantId, applicationId: p.applicationId, publish: body, actor, requestId });
      return received.ok ? ok({ status: 201, body: received.value }) : received;
    },
  });

  route({
    method: "GET", path: PATH, auth: "user", scope: "read", summary: "Endpoint manifest in force, last diff and publish history", params: Id,
    handler: async ({ p, params }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      return ok({ body: await codeInventoryView(ctx, p.tenantId, params.id) });
    },
  });

  route({
    method: "GET", path: `${PATH}/proposals`, auth: "user", scope: "read", summary: "Rules derived from the manifest in force: draft policies, recommendations that cannot be deployed, and active rules the code no longer agrees with", params: Id,
    query: z.object({ limit: z.coerce.number().int().min(1).max(500).default(200) }),
    handler: async ({ p, params, query }) => {
      const app = await getApp(ctx.db, p, params.id);
      if (!app.ok) return app;
      const { rows, policies } = await codeProposalRows(ctx, p.tenantId, params.id, query.limit);
      const external = await externalStates(ctx.db, p.tenantId, rows.flatMap((r) => (r.policyId ? [r.policyId] : [])));
      const brief = (id: string | null) => {
        const policy = id ? policies.get(id) : undefined;
        return policy ? { id: policy.id, title: policy.title, status: policy.status, mode: policy.mode, revision: policy.revision, action: policy.action, scope: policy.scope, explanation: policy.explanation } : null;
      };
      return ok({
        body: {
          items: rows.map(({ tenantId: _tenantId, ...row }) => ({
            ...row,
            deployable: row.policyId !== null,
            stale: row.staleSince !== null,
            policy: brief(row.policyId),
            revisionPolicy: brief(row.revisionPolicyId),
            external: row.policyId ? (external.get(row.policyId) ?? []) : [],
          })),
        },
      });
    },
  });
}
