import { createHash } from "node:crypto";
import { apiTokens, idempotencyKeys } from "@immune/db/schema";
import { hashToken } from "@immune/security";
import { ROLES, type Role, type TokenScope } from "@immune/shared-types";
import { and, eq, isNull } from "drizzle-orm";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { type Actor, actorOf, type AgentPrincipal, type ApiFail, count, type Ctx, effectiveScopes, type Principal, type R, type UserPrincipal } from "./core";

export interface Reply {
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
}

export const PageQuerySchema = z.object({ limit: z.coerce.number().int().min(1).max(200).default(50), cursor: z.string().max(512).optional() });

type AuthKind = "agent" | "user" | "public";

interface Handled<A extends AuthKind, Q, B, P> {
  p: A extends "agent" ? AgentPrincipal : A extends "user" ? UserPrincipal : null;
  actor: Actor;
  query: Q;
  body: B;
  params: P;
  requestId: string;
  req: FastifyRequest;
}

export interface RouteDef<A extends AuthKind, Q extends z.ZodTypeAny, B extends z.ZodTypeAny, P extends z.ZodTypeAny> {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  auth: A;
  scope?: TokenScope;
  summary: string;
  query?: Q;
  body?: B;
  params?: P;
  /** Overrides the server-wide body limit for this route. */
  bodyLimit?: number;
  handler(input: Handled<A, z.infer<Q>, z.infer<B>, z.infer<P>>): Promise<R<Reply>>;
}

export interface RegisteredRoute {
  method: string;
  path: string;
  auth: AuthKind;
  scope?: TokenScope;
  summary: string;
}

export function sendError(reply: FastifyReply, requestId: string, e: ApiFail): FastifyReply {
  return reply.status(e.status).send({ error: { code: e.code, message: e.message, requestId, ...(e.details === undefined ? {} : { details: e.details }) } });
}

const unauthorized: ApiFail = { status: 401, code: "unauthorized", message: "missing or invalid bearer token" };

export async function authenticate(ctx: Ctx, token: string | undefined): Promise<Principal | null> {
  if (!token) return null;
  const kind = token.startsWith("immune_ak_") ? "agent" : token.startsWith("immune_ut_") ? "user" : token.startsWith("immune_mcp_") ? "mcp" : null;
  if (!kind) return null;
  const [row] = await ctx.db.select().from(apiTokens).where(and(eq(apiTokens.tokenHash, hashToken(token)), eq(apiTokens.kind, kind), isNull(apiTokens.revokedAt))).limit(1);
  if (!row) return null;
  if (row.kind === "agent") return row.applicationId ? { kind: "agent", tokenId: row.id, tenantId: row.tenantId, applicationId: row.applicationId } : null;
  const role = ROLES.find((r) => r === row.role) ?? null;
  // An MCP token without an explicit allow-list sees nothing rather than everything.
  const applicationIds = row.kind === "mcp" ? (row.applicationIds ?? []) : null;
  const scopes = effectiveScopes(row.kind === "user" ? (role ?? "viewer") : null, row.scopes);
  // A coding agent may ask for a verification but must never be the one reporting how it went, whatever its token row says.
  if (row.kind === "mcp") scopes.delete("verification:report");
  return { kind: row.kind, tokenId: row.id, tenantId: row.tenantId, userId: row.userId, role: role satisfies Role | null, scopes, applicationIds };
}

export const bearer = (req: FastifyRequest): string | undefined => {
  const h = req.headers.authorization;
  return h?.startsWith("Bearer ") ? h.slice(7).trim() : undefined;
};

function rateLimiter(ctx: Ctx) {
  const windows = new Map<string, { start: number; n: number }>();
  return (p: Principal): number | null => {
    const limit = p.kind === "agent" ? ctx.config.rateLimitPerMinute.agent : ctx.config.rateLimitPerMinute.user;
    const now = ctx.now();
    if (windows.size > 50_000) windows.clear();
    const w = windows.get(p.tokenId);
    if (!w || now - w.start >= 60_000) {
      windows.set(p.tokenId, { start: now, n: 1 });
      return null;
    }
    w.n++;
    return w.n > limit ? Math.max(1, Math.ceil((w.start + 60_000 - now) / 1000)) : null;
  };
}

export function createRouter(app: FastifyInstance, ctx: Ctx) {
  const registered: RegisteredRoute[] = [];
  const limited = rateLimiter(ctx);

  function route<A extends AuthKind, Q extends z.ZodTypeAny = z.ZodUndefined, B extends z.ZodTypeAny = z.ZodUndefined, P extends z.ZodTypeAny = z.ZodUndefined>(def: RouteDef<A, Q, B, P>): void {
    registered.push({ method: def.method, path: def.path, auth: def.auth, scope: def.scope, summary: def.summary });
    app.route({
      method: def.method,
      url: def.path,
      ...(def.bodyLimit === undefined ? {} : { bodyLimit: def.bodyLimit }),
      handler: async (req, reply) => {
        const requestId = req.id;
        let principal: Principal | null = null;
        if (def.auth !== "public") {
          principal = await authenticate(ctx, bearer(req));
          if (!principal) return sendError(reply, requestId, unauthorized);
          // Agent keys reach only the agent endpoints and user/MCP tokens never reach them: 404 keeps the other surface invisible.
          if ((def.auth === "agent") !== (principal.kind === "agent")) return sendError(reply, requestId, { status: 404, code: "not_found", message: "route not found" });
          const retryAfter = limited(principal);
          if (retryAfter !== null) {
            count(ctx, "immune_rate_limited_total");
            reply.header("retry-after", String(retryAfter));
            return sendError(reply, requestId, { status: 429, code: "rate_limited", message: "rate limit exceeded" });
          }
          if (principal.kind !== "agent" && def.scope && !principal.scopes.has(def.scope)) {
            count(ctx, "immune_forbidden_total");
            return sendError(reply, requestId, { status: 403, code: "forbidden", message: `missing scope ${def.scope}` });
          }
        }
        const parse = (schema: z.ZodTypeAny | undefined, value: unknown, where: string): R<unknown> => {
          if (!schema) return { ok: true, value: undefined };
          const parsed = schema.safeParse(value);
          return parsed.success
            ? { ok: true, value: parsed.data }
            : { ok: false, error: { status: 400, code: "validation_failed", message: `invalid ${where}`, details: parsed.error.issues.slice(0, 50).map((i) => ({ path: i.path.join("."), message: i.message, code: i.code })) } };
        };
        const query = parse(def.query, req.query, "query");
        if (!query.ok) return sendError(reply, requestId, query.error);
        const params = parse(def.params, req.params, "path parameters");
        if (!params.ok) return sendError(reply, requestId, params.error);
        const body = parse(def.body, req.body, "body");
        if (!body.ok) return sendError(reply, requestId, body.error);

        const idemKey = def.method !== "GET" && principal && principal.kind !== "agent" ? req.headers["idempotency-key"] : undefined;
        let idem: { key: string } | null = null;
        if (typeof idemKey === "string" && idemKey.length > 0 && principal) {
          if (idemKey.length > 128) return sendError(reply, requestId, { status: 400, code: "validation_failed", message: "Idempotency-Key longer than 128 characters" });
          const routeKey = `${def.method} ${req.url.split("?")[0]}`;
          const bodyHash = createHash("sha256").update(JSON.stringify(req.body ?? null)).digest("hex");
          const now = ctx.now();
          const inserted = await ctx.db
            .insert(idempotencyKeys)
            .values({ principalId: principal.tokenId, key: idemKey, tenantId: principal.tenantId, route: routeKey, bodyHash, createdAt: now, expiresAt: now + 86_400_000 })
            .onConflictDoNothing()
            .returning({ key: idempotencyKeys.key });
          if (inserted.length === 0) {
            const [prev] = await ctx.db.select().from(idempotencyKeys).where(and(eq(idempotencyKeys.principalId, principal.tokenId), eq(idempotencyKeys.key, idemKey))).limit(1);
            if (!prev || prev.route !== routeKey || prev.bodyHash !== bodyHash) return sendError(reply, requestId, { status: 409, code: "idempotency_conflict", message: "Idempotency-Key was already used with a different request" });
            if (prev.statusCode === null) return sendError(reply, requestId, { status: 409, code: "conflict", message: "a request with this Idempotency-Key is still in progress" });
            reply.header("idempotent-replay", "true");
            return prev.statusCode === 204 ? reply.status(204).send() : reply.status(prev.statusCode).send(prev.response);
          }
          idem = { key: idemKey };
        }
        const finishIdem = async (status: number | null, response: unknown) => {
          if (!idem || !principal) return;
          const where = and(eq(idempotencyKeys.principalId, principal.tokenId), eq(idempotencyKeys.key, idem.key));
          // A failed attempt must not poison the key: the caller may fix the cause and retry with the same key.
          if (status === null || status >= 400) await ctx.db.delete(idempotencyKeys).where(where);
          else await ctx.db.update(idempotencyKeys).set({ statusCode: status, response: response ?? null }).where(where);
        };

        let result: R<Reply>;
        try {
          result = await def.handler({
            p: principal as Handled<A, unknown, unknown, unknown>["p"],
            actor: principal ? actorOf(principal) : { type: "system", id: "anonymous" },
            query: query.value as z.infer<Q>,
            body: body.value as z.infer<B>,
            params: params.value as z.infer<P>,
            requestId,
            req,
          });
        } catch (e) {
          await finishIdem(null, null).catch(() => undefined);
          throw e;
        }
        if (!result.ok) {
          await finishIdem(result.error.status, null);
          return sendError(reply, requestId, result.error);
        }
        const status = result.value.status ?? (result.value.body === undefined ? 204 : 200);
        await finishIdem(status, result.value.body);
        for (const [k, v] of Object.entries(result.value.headers ?? {})) reply.header(k, v);
        return result.value.body === undefined ? reply.status(status).send() : reply.status(status).send(result.value.body);
      },
    });
  }

  return { route, registered };
}

export type Router = ReturnType<typeof createRouter>;
export type RouteFn = Router["route"];

export function openApiDocument(routes: readonly RegisteredRoute[], publicUrl: string) {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const r of routes) {
    const path = r.path.replace(/:([A-Za-z]+)/g, "{$1}");
    paths[path] ??= {};
    const entry = paths[path];
    if (!entry) continue;
    entry[r.method.toLowerCase()] = {
      summary: r.summary,
      security: r.auth === "public" ? [] : [{ [r.auth === "agent" ? "agentKey" : "userOrMcpToken"]: r.scope ? [r.scope] : [] }],
      "x-immune-scope": r.scope ?? null,
      parameters: [...r.path.matchAll(/:([A-Za-z]+)/g)].map((m) => ({ name: m[1], in: "path", required: true, schema: { type: "string" } })),
      responses: { default: { description: "See docs/architecture/API.md for request and response shapes." }, "4XX": { $ref: "#/components/responses/Error" } },
    };
  }
  return {
    openapi: "3.1.0",
    info: { title: "Immune control plane", version: "0.1.0", description: "Shapes: docs/architecture/API.md; types: @immune/shared-types, @immune/policy-schema." },
    servers: [{ url: publicUrl }],
    paths,
    components: {
      securitySchemes: { agentKey: { type: "http", scheme: "bearer", description: "immune_ak_…" }, userOrMcpToken: { type: "http", scheme: "bearer", description: "immune_ut_… or immune_mcp_…" } },
      responses: { Error: { description: "ApiError", content: { "application/json": { schema: { type: "object", properties: { error: { type: "object", properties: { code: { type: "string" }, message: { type: "string" }, requestId: { type: "string" }, details: {} }, required: ["code", "message"] } }, required: ["error"] } } } } },
    },
  };
}
