import type { Db, Queryable } from "@fence/db";
import { newId } from "@fence/db";
import { applications, auditEvents } from "@fence/db/schema";
import type { AuditEvent, Result, Role, TokenScope } from "@fence/shared-types";
import { err, TOKEN_SCOPES } from "@fence/shared-types";
import { and, eq, isNull, type SQL, sql } from "drizzle-orm";
import type { AnyPgColumn } from "drizzle-orm/pg-core";
import type { Logger } from "pino";
import type { EventBus } from "./events";
import type { GeoResolver } from "@fence/log-drain/geo";
import type { SlackNotifier } from "./adapters/slack";
import type { LlmProvider } from "@fence/ai";
import type { Redis } from "ioredis";

export interface Config {
  databaseUrl: string;
  redisUrl: string | null;
  publicUrl: string;
  dashboardUrl: string;
  bundleTtlSeconds: number;
  eventsRetentionDays: number;
  auditRetentionDays: number;
  agentLiveMs: number;
  agentStaleMs: number;
  approvalTtlMs: number;
  rateLimitPerMinute: { user: number; agent: number };
  logLevel: string;
  /** User ids allowed to act on state shared by every tenant (signing keys, the global advisory catalogue). */
  platformOperators: readonly string[];
  /** How long a request waits for the customer's firewall API before answering; the external call keeps running after that. */
  externalSyncWaitMs: number;
  /** API roots for the repository link; overridden for GitHub Enterprise Server or a private registry. */
  githubApiUrl: string;
  npmRegistryUrl: string;
  logDrain: {
    maxBodyBytes: number;
    maxBatchesPerMinute: number;
    /** A drain with no batch for this long gets its finished window closed by the worker. */
    idleCloseMs: number;
    /** Local geo table (JSON array of `{ cidr, country?, asn? }`), inline or as a file path. Neither set = no country dimension. */
    geoRanges: string | null;
    geoRangesFile: string | null;
  };
  codeInventory: {
    maxBodyBytes: number;
    /** DRAFT policies one publish may create; the rest stay as rows without a policy and are drafted by the next publish. */
    maxDraftsPerPublish: number;
    historyKept: number;
  };
  logSources: {
    pullIntervalMs: number;
    /** A pull never asks for events newer than now minus this: the provider needs time to index them. */
    indexingMarginMs: number;
    /** Each pull re-reads this much before its cursor, to catch events indexed late; event ids keep them from counting twice. */
    overlapMs: number;
    maxEventsPerRun: number;
    maxBackoffMs: number;
  };
  alarms: {
    enabled: boolean;
    /** Raw entries per application kept in Redis for alarm windows; the key expires this long after the last batch. */
    bufferTtlMs: number;
    bufferMaxEntries: number;
    /** A second firing of the same (application, alarm, key) inside this is folded into the first. */
    cooldownMs: number;
    maxFiringsPerBatch: number;
    /** Per-tenant model budget for alarm agents: calls per rolling hour and tokens per rolling day. */
    llmCallsPerTenantPerHour: number;
    llmTokensPerTenantPerDay: number;
    /** Ceiling for one agent call (prompt bytes + output), as the workflow reserves it before calling. */
    llmTokensPerCall: number;
    model: string;
    /** Off by default: when on, an agent proposal is validated and submitted, and moves to SHADOW only if `authorize` allows it. */
    autoShadow: boolean;
    agentBatch: number;
  };
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const num = (v: string | undefined, d: number) => (v && Number.isFinite(Number(v)) ? Number(v) : d);
  return {
    databaseUrl: env.DATABASE_URL ?? "postgres://fence:fence@localhost:55480/fence",
    redisUrl: env.REDIS_URL === "" ? null : (env.REDIS_URL ?? "redis://localhost:56380"),
    publicUrl: env.FENCE_CONTROL_PLANE_URL ?? "http://localhost:4100",
    dashboardUrl: env.FENCE_DASHBOARD_URL ?? "http://localhost:4000",
    bundleTtlSeconds: num(env.FENCE_BUNDLE_TTL_SECONDS, 86_400),
    eventsRetentionDays: num(env.FENCE_RETENTION_EVENTS_DAYS, 30),
    auditRetentionDays: num(env.FENCE_RETENTION_AUDIT_DAYS, 365),
    agentLiveMs: num(env.FENCE_AGENT_LIVE_MS, 90_000),
    agentStaleMs: 600_000,
    approvalTtlMs: 7 * 86_400_000,
    rateLimitPerMinute: { user: num(env.FENCE_RATE_LIMIT_USER, 600), agent: num(env.FENCE_RATE_LIMIT_AGENT, 6000) },
    logLevel: env.LOG_LEVEL ?? "info",
    platformOperators: (env.FENCE_PLATFORM_OPERATORS ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    externalSyncWaitMs: num(env.FENCE_EXTERNAL_SYNC_WAIT_MS, 8000),
    githubApiUrl: env.FENCE_GITHUB_API_URL || "https://api.github.com",
    npmRegistryUrl: env.FENCE_NPM_REGISTRY_URL || "https://registry.npmjs.org",
    logDrain: {
      maxBodyBytes: num(env.FENCE_LOG_DRAIN_MAX_BODY_BYTES, 4 * 1024 * 1024),
      maxBatchesPerMinute: num(env.FENCE_LOG_DRAIN_MAX_BATCHES_PER_MINUTE, 600),
      idleCloseMs: num(env.FENCE_LOG_DRAIN_IDLE_CLOSE_MS, 120_000),
      geoRanges: env.FENCE_GEO_RANGES || null,
      geoRangesFile: env.FENCE_GEO_RANGES_FILE || null,
    },
    codeInventory: {
      maxBodyBytes: num(env.FENCE_CODE_INVENTORY_MAX_BODY_BYTES, 2 * 1024 * 1024),
      maxDraftsPerPublish: num(env.FENCE_CODE_INVENTORY_MAX_DRAFTS, 200),
      historyKept: 20,
    },
    logSources: {
      pullIntervalMs: num(env.FENCE_LOG_SOURCE_PULL_INTERVAL_MS, 60_000),
      indexingMarginMs: num(env.FENCE_LOG_SOURCE_INDEXING_MARGIN_MS, 60_000),
      overlapMs: num(env.FENCE_LOG_SOURCE_OVERLAP_MS, 120_000),
      maxEventsPerRun: num(env.FENCE_LOG_SOURCE_MAX_EVENTS, 5000),
      maxBackoffMs: num(env.FENCE_LOG_SOURCE_MAX_BACKOFF_MS, 15 * 60_000),
    },
    alarms: {
      enabled: env.FENCE_ALARMS_ENABLED !== "false",
      bufferTtlMs: num(env.FENCE_ALARM_BUFFER_TTL_MS, 5 * 60_000),
      bufferMaxEntries: num(env.FENCE_ALARM_BUFFER_MAX_ENTRIES, 5000),
      cooldownMs: num(env.FENCE_ALARM_COOLDOWN_MS, 15 * 60_000),
      maxFiringsPerBatch: num(env.FENCE_ALARM_MAX_FIRINGS_PER_BATCH, 20),
      llmCallsPerTenantPerHour: num(env.FENCE_ALARM_LLM_CALLS_PER_HOUR, 20),
      llmTokensPerTenantPerDay: num(env.FENCE_ALARM_LLM_TOKENS_PER_DAY, 500_000),
      llmTokensPerCall: num(env.FENCE_ALARM_LLM_TOKENS_PER_CALL, 60_000),
      model: env.FENCE_ALARM_MODEL || "claude-opus-5-5",
      autoShadow: env.FENCE_ALARM_AUTO_SHADOW === "true",
      agentBatch: num(env.FENCE_ALARM_AGENT_BATCH, 10),
    },
  };
}

export interface Ctx {
  db: Db;
  config: Config;
  log: Logger;
  events: EventBus;
  slack: SlackNotifier;
  metrics: Map<string, number>;
  now(): number;
  /** Transport handed to the external firewall enforcers; tests point it at a fake provider. */
  externalFetch?: typeof fetch;
  /** Country / ASN lookup for log drain entries; absent = the country dimension stays empty. */
  geo?: GeoResolver;
  /** Command connection for short-lived state (the alarm raw-log buffer). Absent when REDIS_URL is unset. */
  redis?: Redis;
  /** Model behind the alarm agents. Absent = AI unavailable: alarms are still recorded, without a proposal. */
  llm?: LlmProvider;
}

export const count = (ctx: Ctx, metric: string, by = 1): void => {
  ctx.metrics.set(metric, (ctx.metrics.get(metric) ?? 0) + by);
};

export interface ApiFail {
  status: number;
  code: string;
  message: string;
  details?: unknown;
}
export type R<T> = Result<T, ApiFail>;

export const fail = (status: number, code: string, message: string, details?: unknown): { ok: false; error: ApiFail } =>
  err({ status, code, message, details });
/** Used for both "does not exist" and "belongs to another tenant": callers must not be able to tell them apart. */
export const notFound = (what = "resource") => fail(404, "not_found", `${what} not found`);
export const illegalTransition = (from: string, to: string, allowed: readonly string[]) =>
  fail(409, "illegal_transition", `cannot move from ${from} to ${to}`, { from, to, allowed });

export interface AgentPrincipal {
  kind: "agent";
  tokenId: string;
  tenantId: string;
  applicationId: string;
}
export interface UserPrincipal {
  kind: "user" | "mcp";
  tokenId: string;
  tenantId: string;
  userId: string | null;
  role: Role | null;
  scopes: ReadonlySet<TokenScope>;
  /** MCP allow-list; null = every application of the tenant. */
  applicationIds: readonly string[] | null;
}
export type Principal = AgentPrincipal | UserPrincipal;

export interface Actor {
  type: AuditEvent["actorType"];
  id: string;
}
export const SYSTEM: Actor = { type: "system", id: "control-plane" };
export const actorOf = (p: Principal): Actor =>
  p.kind === "agent" ? { type: "agent", id: p.tokenId } : { type: p.kind === "mcp" ? "mcp-client" : "user", id: p.userId ?? p.tokenId };

const ALL = new Set<TokenScope>(TOKEN_SCOPES);
const ROLE_SCOPES: Record<Role, ReadonlySet<TokenScope>> = {
  owner: ALL,
  admin: ALL,
  security: new Set(TOKEN_SCOPES.filter((s) => s !== "authority:write" && s !== "integrations:write")),
  developer: new Set<TokenScope>(["read", "verification:request", "restoration:request"]),
  viewer: new Set<TokenScope>(["read"]),
};
export function effectiveScopes(role: Role | null, tokenScopes: readonly string[]): Set<TokenScope> {
  const allowed = role ? ROLE_SCOPES[role] : ALL;
  return new Set(TOKEN_SCOPES.filter((s) => tokenScopes.includes(s) && allowed.has(s)));
}

/** Platform operators are named by user id in configuration; MCP tokens and tenant roles never qualify. */
export const isPlatformOperator = (ctx: Ctx, p: UserPrincipal): boolean => p.kind === "user" && p.userId !== null && ctx.config.platformOperators.includes(p.userId);

export const canSeeApp = (p: UserPrincipal, applicationId: string): boolean => p.applicationIds === null || p.applicationIds.includes(applicationId);

export type AppRow = typeof applications.$inferSelect;

export async function getApp(q: Queryable, p: UserPrincipal, applicationId: string): Promise<R<AppRow>> {
  if (!canSeeApp(p, applicationId)) return notFound("application");
  const [row] = await q
    .select()
    .from(applications)
    .where(and(eq(applications.id, applicationId), eq(applications.tenantId, p.tenantId), isNull(applications.deletedAt)))
    .limit(1);
  return row ? { ok: true, value: row } : notFound("application");
}

/** Serializes every desired-state change of one application; the bundle revision counter lives on this row. */
export async function lockApp(tx: Queryable, tenantId: string, applicationId: string): Promise<AppRow | null> {
  const [row] = await tx
    .select()
    .from(applications)
    .where(and(eq(applications.id, applicationId), eq(applications.tenantId, tenantId), isNull(applications.deletedAt)))
    .for("update");
  return row ?? null;
}

export interface AuditInput {
  tenantId: string;
  actor: Actor;
  action: string;
  resourceType: string;
  resourceId: string;
  applicationId?: string | null;
  requestId?: string | null;
  outcome?: AuditEvent["outcome"];
  detail?: Record<string, unknown>;
}

export async function audit(ctx: Ctx, q: Queryable, e: AuditInput): Promise<void> {
  const at = ctx.now();
  await q.insert(auditEvents).values({
    id: newId("aud"),
    tenantId: e.tenantId,
    at,
    actorType: e.actor.type,
    actorId: e.actor.id,
    action: e.action,
    resourceType: e.resourceType,
    resourceId: e.resourceId,
    applicationId: e.applicationId ?? null,
    requestId: e.requestId ?? null,
    outcome: e.outcome ?? "success",
    detail: e.detail ?? {},
    expiresAt: at + ctx.config.auditRetentionDays * 86_400_000,
  });
}

/* ───────────── Cursor pagination: (sort key, id) descending ───────────── */

export interface PageQuery {
  limit: number;
  cursor?: string;
}

interface Cursor {
  k: number;
  id: string;
}

function decodeCursor(cursor: string | undefined): Cursor | null {
  if (!cursor) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
    if (typeof parsed === "object" && parsed !== null && "k" in parsed && "id" in parsed && typeof parsed.k === "number" && typeof parsed.id === "string")
      return { k: parsed.k, id: parsed.id };
  } catch {
    return null;
  }
  return null;
}

export function cursorWhere(keyCol: AnyPgColumn, idCol: AnyPgColumn, page: PageQuery, dir: "desc" | "asc" = "desc"): SQL | undefined {
  const c = decodeCursor(page.cursor);
  if (!c) return undefined;
  return dir === "desc" ? sql`(${keyCol}, ${idCol}) < (${c.k}, ${c.id})` : sql`(${keyCol}, ${idCol}) > (${c.k}, ${c.id})`;
}

export function toPage<Row, T>(rows: Row[], page: PageQuery, key: (r: Row) => Cursor, map: (r: Row) => T): { items: T[]; nextCursor: string | null } {
  const slice = rows.slice(0, page.limit);
  const last = slice[slice.length - 1];
  const nextCursor = rows.length > page.limit && last ? Buffer.from(JSON.stringify(key(last)), "utf8").toString("base64url") : null;
  return { items: slice.map(map), nextCursor };
}

/** Application filter for list queries: explicit id must be visible (else 404); MCP tokens are confined to their allow-list. */
export function appScope(p: UserPrincipal, col: AnyPgColumn, applicationId: string | undefined): R<SQL | undefined> {
  if (applicationId !== undefined) return canSeeApp(p, applicationId) ? { ok: true, value: eq(col, applicationId) } : notFound("application");
  if (p.applicationIds === null) return { ok: true, value: undefined };
  return { ok: true, value: sql`${col} = ANY(${sql.param([...p.applicationIds])}::text[])` };
}

type Tx = Parameters<Parameters<Db["transaction"]>[0]>[0];

/**
 * Runs `fn` in a transaction that commits only on an ok Result: a domain failure rolls back whatever the attempt
 * already wrote, so a refused action can never leave partial state behind.
 */
export async function txResult<T>(ctx: Ctx, fn: (tx: Tx) => Promise<R<T>>): Promise<R<T>> {
  const box: { failure: R<T> | null } = { failure: null };
  try {
    return await ctx.db.transaction(async (tx) => {
      const result = await fn(tx);
      if (!result.ok) {
        box.failure = result;
        tx.rollback();
      }
      return result;
    });
  } catch (e) {
    if (box.failure) return box.failure;
    throw e;
  }
}

/** Refusals are security evidence; they are recorded outside the rolled-back transaction. */
export async function auditDenied(ctx: Ctx, e: AuditInput, failure: ApiFail): Promise<void> {
  if (failure.status !== 403 && failure.status !== 409) return;
  await audit(ctx, ctx.db, { ...e, outcome: "denied", detail: { ...e.detail, code: failure.code, message: failure.message } });
  // The authority decision was written inside the transaction that just rolled back; a "never" must stay on record.
  if (failure.code !== "authority_forbidden") return;
  const d = typeof failure.details === "object" && failure.details !== null ? (failure.details as Record<string, unknown>) : {};
  await audit(ctx, ctx.db, { ...e, action: "authority.authorize", resourceType: "authority", resourceId: typeof d.action === "string" ? d.action : "unknown", outcome: "denied", detail: { decision: "forbidden", reason: d.reason ?? null, attempted: e.action } });
}
