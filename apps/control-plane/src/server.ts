import type { ServerResponse } from "node:http";
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { AnthropicProvider, type LlmProvider } from "@fence/ai";
import { createDb, type DbHandle } from "@fence/db";
import { approvals, integrations } from "@fence/db/schema";
import { and, eq, sql } from "drizzle-orm";
import Fastify, { type FastifyBaseLogger, type FastifyInstance } from "fastify";
import { Redis } from "ioredis";
import pino, { type Logger } from "pino";
import { ok } from "@fence/shared-types";
import { z } from "zod";
import { loadLocalGeoResolver } from "./adapters/geo.local-adapter";
import { createSlackNotifier, slackSettings } from "./adapters/slack";
import { audit, canSeeApp, type Config, type Ctx, loadConfig, lockApp, txResult } from "./core";
import { createEventBus, type SecurityEvent } from "./events";
import { authenticate, bearer, createRouter, openApiDocument, sendError } from "./http";
import { agentRoutes } from "./routes/agent";
import { alarmRoutes } from "./routes/alarms";
import { appRoutes } from "./routes/apps";
import { codeInventoryRoutes } from "./routes/code-inventory";
import { intelRoutes } from "./routes/intel";
import { LOG_DRAIN_INGEST_ROUTE, logDrainRoutes, ORIGIN_LOG_DRAIN_INGEST_ROUTE, registerLogDrainIngest } from "./routes/log-drains";
import { logSourceRoutes } from "./routes/log-sources";
import { originLogDrainRoutes } from "./routes/origin-log-drains";
import { policyRoutes } from "./routes/policies";
import { repositoryRoutes } from "./routes/repository";
import { responseRoutes } from "./routes/response";
import { handleRuleAction, isRuleAction, RULE_LINK_ACTIONS } from "./services/slack-rules";
import { ensureActiveKey } from "./services/bundles";
import { afterPolicyChange } from "./services/external-enforcement";
import { activatePolicy } from "./services/policies";
import { decideApproval } from "./services/quarantines";
import { reportDecision, SLACK_APPROVE_ACTIVATE } from "./services/slack-reviews";

export interface ControlPlane {
  app: FastifyInstance;
  ctx: Ctx;
  close(): Promise<void>;
}

export interface BuildOptions {
  config?: Partial<Config>;
  logger?: Logger;
  now?: () => number;
  externalFetch?: typeof fetch;
  /** Model for the alarm agents. Undefined = Anthropic when ANTHROPIC_API_KEY is set; null = none (AI unavailable). */
  llm?: LlmProvider | null;
}

function connectRedis(url: string | null, log: Logger): { pub: Redis; sub: Redis; cmd: Redis } | null {
  if (!url) return null;
  const opts = { lazyConnect: false, maxRetriesPerRequest: 1, enableOfflineQueue: false, retryStrategy: (times: number) => Math.min(times * 500, 10_000) };
  const pub = new Redis(url, opts);
  const sub = new Redis(url, opts);
  // Commands may be issued before the first connect completes; a short timeout keeps a dead Redis off the ingest path.
  const cmd = new Redis(url, { ...opts, enableOfflineQueue: true, commandTimeout: 1000 });
  // Redis is an accelerator (fan-out, worker queue). Its absence is logged once per state change, never fatal.
  let warned = false;
  for (const client of [pub, sub, cmd]) {
    client.on("error", (e) => {
      if (!warned) log.warn({ err: e.message }, "redis unavailable; continuing with in-process event delivery");
      warned = true;
    });
    client.on("ready", () => {
      warned = false;
    });
  }
  return { pub, sub, cmd };
}

const SlackUser = z.object({ user: z.object({ id: z.string() }), actions: z.array(z.object({ action_id: z.string(), value: z.string().optional() })).min(1), response_url: z.string().max(2000).optional(), message: z.object({ blocks: z.array(z.unknown()).max(50).optional() }).optional() });
const GENERIC_DECISIONS: Record<string, "approved" | "rejected" | undefined> = { "fence.approval.approve": "approved", [SLACK_APPROVE_ACTIVATE]: "approved", "fence.approval.reject": "rejected" };
const SlackValue = z.object({ approvalId: z.string(), actionHash: z.string().optional(), tenantId: z.string() });

export interface Runtime {
  ctx: Ctx;
  redisReady(): boolean;
  close(): Promise<void>;
}

/** Everything except HTTP: shared by the server and the worker so both run the same service code. */
export async function createRuntime(options: BuildOptions = {}): Promise<Runtime> {
  const config: Config = { ...loadConfig(), ...options.config };
  const log = options.logger ?? pino({ level: config.logLevel, redact: ["req.headers.authorization", "*.botToken", "*.privateKeyPem", "*.signingSecret", "*.token"] });
  const geo = loadLocalGeoResolver(config.logDrain);
  if (!geo.ok) throw new Error(`invalid geo configuration: ${geo.error}`);
  const handle: DbHandle = createDb(config.databaseUrl);
  const redis = connectRedis(config.redisUrl, log);
  const ctx: Ctx = {
    db: handle.db,
    config,
    log,
    events: createEventBus(log, redis?.pub ?? null, redis?.sub ?? null),
    slack: createSlackNotifier(handle.db, options.externalFetch),
    metrics: new Map(),
    now: options.now ?? Date.now,
    externalFetch: options.externalFetch,
    geo: geo.value ?? undefined,
    redis: redis?.cmd,
    llm: options.llm === null ? undefined : (options.llm ?? (process.env.ANTHROPIC_API_KEY ? new AnthropicProvider(config.alarms.model) : undefined)),
  };
  await ensureActiveKey(ctx.db, ctx.now());
  return {
    ctx,
    redisReady: () => redis?.pub.status === "ready",
    async close() {
      await ctx.events.close();
      redis?.pub.disconnect();
      redis?.sub.disconnect();
      redis?.cmd.disconnect();
      await handle.close();
    },
  };
}

export async function buildControlPlane(options: BuildOptions = {}): Promise<ControlPlane> {
  const runtime = await createRuntime(options);
  const { ctx } = runtime;
  const { config, log } = ctx;

  const app = Fastify({
    loggerInstance: log as FastifyBaseLogger,
    bodyLimit: 8 * 1024 * 1024,
    genReqId: (req) => {
      const given = req.headers["x-request-id"];
      return typeof given === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(given) ? given : `req_${randomUUID()}`;
    },
  });
  const started = Date.now();

  for (const type of ["text/plain", "text/csv", "application/x-ndjson", "application/x-www-form-urlencoded"]) {
    app.addContentTypeParser(type, { parseAs: "string" }, (_req, body, done) => done(null, body));
  }
  app.addHook("onRequest", async (req, reply) => {
    reply.header("x-request-id", req.id);
  });
  app.addHook("onResponse", async (_req, reply) => {
    const bucket = `fence_http_responses_total{class="${Math.floor(reply.statusCode / 100)}xx"}`;
    ctx.metrics.set(bucket, (ctx.metrics.get(bucket) ?? 0) + 1);
  });
  app.setNotFoundHandler((req, reply) => sendError(reply, req.id, { status: 404, code: "not_found", message: "route not found" }));
  app.setErrorHandler((error: unknown, req, reply) => {
    const e = typeof error === "object" && error !== null ? (error as { statusCode?: number; code?: string; message?: string }) : {};
    if (e.statusCode === 413 || e.code === "FST_ERR_CTP_BODY_TOO_LARGE") return sendError(reply, req.id, { status: 413, code: "payload_too_large", message: "request body too large" });
    if (e.statusCode !== undefined && e.statusCode >= 400 && e.statusCode < 500) return sendError(reply, req.id, { status: 400, code: "validation_failed", message: (e.message ?? "malformed request").slice(0, 200) });
    log.error({ err: error, requestId: req.id }, "unhandled error");
    // Internal detail stays in the log; the caller gets the request id to quote.
    return sendError(reply, req.id, { status: 500, code: "internal_error", message: "internal error" });
  });

  app.get("/healthz", async () => ({ status: "ok", uptimeSeconds: Math.round((Date.now() - started) / 1000) }));
  app.get("/readyz", async (_req, reply) => {
    let postgres: "ok" | "down" = "ok";
    try {
      await ctx.db.execute(sql`select 1`);
    } catch {
      postgres = "down";
    }
    const redisState = runtime.redisReady() ? "ok" : "down";
    return reply.status(postgres === "ok" ? 200 : 503).send({ status: postgres === "ok" ? "ready" : "not-ready", checks: { postgres, redis: redisState } });
  });
  app.get("/metrics", async (_req, reply) => {
    const lines = [`fence_uptime_seconds ${Math.round((Date.now() - started) / 1000)}`, `fence_redis_up ${runtime.redisReady() ? 1 : 0}`, ...[...ctx.metrics.entries()].sort().map(([k, v]) => `${k} ${v}`)];
    return reply.type("text/plain; version=0.0.4").send(`${lines.join("\n")}\n`);
  });

  const { route, registered } = createRouter(app, ctx);
  agentRoutes(route, ctx);
  appRoutes(route, ctx);
  policyRoutes(route, ctx);
  responseRoutes(route, ctx);
  intelRoutes(route, ctx);
  logDrainRoutes(route, ctx);
  logSourceRoutes(route, ctx);
  originLogDrainRoutes(route, ctx);
  repositoryRoutes(route, ctx);
  codeInventoryRoutes(route, ctx);
  alarmRoutes(route, ctx);
  await registerLogDrainIngest(app, ctx);
  app.get("/v1/openapi.json", async () => openApiDocument([...registered, LOG_DRAIN_INGEST_ROUTE, ORIGIN_LOG_DRAIN_INGEST_ROUTE, { method: "GET", path: "/v1/events/stream", auth: "user", scope: "read", summary: "SSE stream of security events" }], config.publicUrl));

  // Open streams would otherwise keep close() waiting forever on shutdown.
  const openStreams = new Set<ServerResponse>();
  app.addHook("preClose", async () => {
    for (const stream of openStreams) stream.end();
  });

  app.get("/v1/events/stream", async (req, reply) => {
    // Header only: a token in the query string ends up in proxy logs, browser history and Referer headers.
    const q = z.object({ applicationId: z.string().optional() }).safeParse(req.query);
    const principal = await authenticate(ctx, bearer(req));
    if (!principal || principal.kind === "agent") return sendError(reply, req.id, { status: 401, code: "unauthorized", message: "missing or invalid bearer token" });
    if (!principal.scopes.has("read")) return sendError(reply, req.id, { status: 403, code: "forbidden", message: "missing scope read" });
    const only = q.success ? q.data.applicationId : undefined;
    if (only && !canSeeApp(principal, only)) return sendError(reply, req.id, { status: 404, code: "not_found", message: "application not found" });
    reply.hijack();
    reply.raw.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache, no-transform", connection: "keep-alive", "x-accel-buffering": "no", "x-request-id": req.id });
    reply.raw.write(": connected\n\n");
    const unsubscribe = ctx.events.subscribe((event: SecurityEvent) => {
      if (event.tenantId !== principal.tenantId) return;
      if (only && event.applicationId !== only) return;
      if (event.applicationId && !canSeeApp(principal, event.applicationId)) return;
      reply.raw.write(`id: ${event.id}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
    });
    const ping = setInterval(() => reply.raw.write(": ping\n\n"), 15_000);
    openStreams.add(reply.raw);
    reply.raw.on("close", () => {
      clearInterval(ping);
      unsubscribe();
      openStreams.delete(reply.raw);
    });
  });

  /* Slack calls these without a bearer token: the request signature is the authentication. */
  const verifySlack = async (rawBody: string, headers: Record<string, unknown>, tenantId: string): Promise<boolean> => {
    const settings = await slackSettings(ctx.db, tenantId);
    const ts = headers["x-slack-request-timestamp"];
    const sig = headers["x-slack-signature"];
    if (!settings.signingSecret || typeof ts !== "string" || typeof sig !== "string") return false;
    if (!/^\d+$/.test(ts) || Math.abs(ctx.now() / 1000 - Number(ts)) > 300) return false;
    const expected = `v0=${createHmac("sha256", settings.signingSecret).update(`v0:${ts}:${rawBody}`).digest("hex")}`;
    return expected.length === sig.length && timingSafeEqual(Buffer.from(expected), Buffer.from(sig));
  };

  app.post("/v1/integrations/slack/interactions", async (req, reply) => {
    const raw = typeof req.body === "string" ? req.body : "";
    let payload: unknown;
    try {
      payload = JSON.parse(new URLSearchParams(raw).get("payload") ?? "");
    } catch {
      return sendError(reply, req.id, { status: 400, code: "validation_failed", message: "missing or malformed payload" });
    }
    const parsed = SlackUser.safeParse(payload);
    const action = parsed.success ? parsed.data.actions[0] : undefined;
    let valueJson: unknown;
    try {
      valueJson = JSON.parse(action?.value ?? "");
    } catch {
      valueJson = null;
    }
    const value = SlackValue.safeParse(valueJson);
    if (!parsed.success || !action || !value.success) return sendError(reply, req.id, { status: 400, code: "validation_failed", message: "unsupported interaction" });
    // The tenant named in the button only selects which signing secret to check; a forged value fails the signature.
    if (!(await verifySlack(raw, req.headers, value.data.tenantId))) return sendError(reply, req.id, { status: 401, code: "unauthorized", message: "invalid Slack signature" });
    if (RULE_LINK_ACTIONS.has(action.action_id)) return reply.send({ ok: true });
    const settings = await slackSettings(ctx.db, value.data.tenantId);
    const actor = { type: "slack-user" as const, id: parsed.data.user.id };
    // Exact ids only: a substring match once made every button that was not "reject" count as an approval.
    const decision = GENERIC_DECISIONS[action.action_id];
    const rule = isRuleAction(action.action_id);
    if (!decision && !rule) return sendError(reply, req.id, { status: 400, code: "validation_failed", message: "unsupported interaction" });
    if (!settings.approverSlackUserIds.includes(parsed.data.user.id)) {
      await audit(ctx, ctx.db, { tenantId: value.data.tenantId, actor, action: decision ? `approval.${decision === "approved" ? "approve" : "reject"}` : "approval.slack-action", resourceType: "approval", resourceId: value.data.approvalId, outcome: "denied", detail: { reason: "slack user is not an allowed approver", actionId: action.action_id } });
      return reply.send({ ok: false, text: "You are not allowed to decide approvals for this workspace." });
    }
    if (!decision) return reply.send(await handleRuleAction(ctx, { tenantId: value.data.tenantId, approvalId: value.data.approvalId, actionHash: value.data.actionHash ?? null, actionId: action.action_id, actor, requestId: req.id }));
    const [target] = await ctx.db.select({ applicationId: approvals.applicationId }).from(approvals).where(and(eq(approvals.id, value.data.approvalId), eq(approvals.tenantId, value.data.tenantId))).limit(1);
    if (!target) return reply.send({ ok: false, text: "Approval not found." });
    const result = await txResult(ctx, async (tx) => {
      await lockApp(tx, value.data.tenantId, target.applicationId);
      const decided = await decideApproval(ctx, tx, value.data.tenantId, value.data.approvalId, decision, value.data.actionHash ?? null, actor, "via Slack", req.id);
      if (!decided.ok || decision !== "approved" || action.action_id !== SLACK_APPROVE_ACTIVATE || decided.value.approval.kind !== "policy-activation" || !decided.value.policy) return decided;
      const active = await activatePolicy(ctx, tx, decided.value.policy, decided.value.policy.mode === "enforce" ? "ENFORCING" : "SHADOW", actor, req.id);
      return active.ok ? ok({ ...decided.value, policy: active.value.policy }) : active;
    });
    // Slack expects an answer within three seconds: the firewall is called afterwards and the message is then replaced with the outcome.
    if (result.ok) {
      const notice = { tenantId: value.data.tenantId, approval: result.value.approval, policyId: result.value.approval.policyId, verdict: decision, actor, responseUrl: parsed.data.response_url ?? null, originalBlocks: parsed.data.message?.blocks ?? [] };
      void afterPolicyChange(ctx, value.data.tenantId, target.applicationId, actor, req.id)
        .then(() => reportDecision(ctx, notice))
        .catch((e: unknown) => ctx.log.warn({ err: e, approvalId: value.data.approvalId }, "Slack decision follow-up failed"));
    }
    return reply.send(result.ok ? { ok: true, text: `Approval ${decision}.` } : { ok: false, text: `Not applied: ${result.error.code}` });
  });

  app.post("/v1/integrations/slack/events", async (req, reply) => {
    const body = z.object({ type: z.string(), challenge: z.string().optional(), team_id: z.string().optional() }).safeParse(req.body);
    if (!body.success) return sendError(reply, req.id, { status: 400, code: "validation_failed", message: "malformed Slack event" });
    const rows = await ctx.db.select({ tenantId: integrations.tenantId }).from(integrations).where(and(eq(integrations.provider, "slack"), eq(integrations.connected, true))).limit(500);
    // JSON bodies are re-serialized by the parser, so the signature is checked against the canonical re-encoding.
    const raw = JSON.stringify(req.body);
    let verified = false;
    for (const r of rows) if (await verifySlack(raw, req.headers, r.tenantId)) verified = true;
    if (!verified) return sendError(reply, req.id, { status: 401, code: "unauthorized", message: "invalid Slack signature" });
    return reply.send(body.data.type === "url_verification" ? { challenge: body.data.challenge ?? "" } : { ok: true });
  });

  return {
    app,
    ctx,
    async close() {
      await app.close();
      await runtime.close();
    },
  };
}
