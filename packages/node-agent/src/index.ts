import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspectJson, patchServers, trackResponseSize, wireSize } from "@immune/instrumentation";
import { isBlocking } from "@immune/policy-engine";
import type { Decision, EvaluationContext, Hook } from "@immune/policy-schema";
import type { Result, TelemetryBatch } from "@immune/shared-types";
import { literalRoute, normalizeRoute, privateIds } from "@immune/telemetry";
import { Control, type Options } from "./control";
import { authFailureTracker, originSessionId, suspiciousQuerySignatures } from "./heuristics";

export type { Options } from "./control";

export type Identity = NonNullable<EvaluationContext["identity"]> & {
  authenticationOutcome?: "success" | "failure";
};
export interface OperationMeta {
  resourceId?: string;
  resourceType?: string;
  resourceTenantId?: string;
  sensitivity?: "low" | "medium" | "high" | "critical";
  authorizationOutcome?: "allowed" | "denied";
}
type Event = TelemetryBatch["events"][number];
type Listener = (req: IncomingMessage, res: ServerResponse) => unknown;
interface Context {
  ctx: EvaluationContext;
  req: IncomingMessage;
  res: ServerResponse;
  base: Event;
  start: number;
  blocked?: ImmuneBlockedError;
  signals?: string[];
  preSignals?: string[];
  literalRoute?: string;
}
const blockTag = Symbol.for("@immune/node/blocked");
export class ImmuneBlockedError extends Error {
  readonly [blockTag] = true;
  static override [Symbol.hasInstance](value: unknown) {
    return value instanceof Error && blockTag in value;
  }
  constructor(
    readonly requestId: string,
    readonly statusCode: number,
  ) {
    super("request_blocked");
    this.name = "ImmuneBlockedError";
  }
}
function blocked(c: Context, decision: Decision) {
  const { req, res } = c;
  const status =
    decision.action === "quarantine"
      ? 503
      : decision.action === "rate-limit"
        ? 429
        : decision.action === "require-step-up-auth"
          ? 401
          : 403;
  const error = new ImmuneBlockedError(c.base.requestId, status);
  c.blocked = error;
  if (!res.headersSent && !res.writableEnded && !res.destroyed) {
    res.statusCode = status;
    res.removeHeader("content-length");
    res.removeHeader("content-encoding");
    res.setHeader("content-type", "application/json");
    res.setHeader("cache-control", "no-store");
    if (status === 503 || status === 429)
      res.setHeader("retry-after", String(decision.retryAfterSeconds ?? 60));
    if (status === 401) res.setHeader("www-authenticate", "StepUp");
    res.end(JSON.stringify({ error: "request_blocked", requestId: error.requestId }));
    req.resume();
  } else if (!res.writableEnded) res.destroy();
  return error;
}
const routeTag = Symbol.for("@immune/node/route");
function frameworkRoute(req: IncomingMessage) {
  const routed = req as IncomingMessage & {
    [routeTag]?: unknown;
    route?: { path?: unknown };
    baseUrl?: string;
  };
  const express = routed.route?.path;
  if (typeof express === "string") return normalizeRoute((routed.baseUrl ?? "") + express);
  const tagged = routed[routeTag];
  return typeof tagged === "string" ? normalizeRoute(tagged) : undefined;
}

export interface FastifyRequestLike {
  raw: IncomingMessage;
  routeOptions?: { url?: unknown };
  routerPath?: unknown;
}
export interface FastifyInstanceLike {
  addHook(
    name: "onRequest",
    hook: (request: FastifyRequestLike, reply: unknown, done: () => void) => void,
  ): unknown;
}
export interface FastifyPlugin {
  (instance: FastifyInstanceLike, options: unknown, done: () => void): void;
  [key: symbol]: unknown;
}
// Express decorates the raw IncomingMessage with the matched route, so the http.Server hook can read it.
// Fastify keeps it on its own request wrapper, which never reaches that hook: the template has to be
// copied onto the raw request from inside Fastify, once its router has matched.
function tagFastifyRoute(request: FastifyRequestLike, _reply: unknown, done: () => void) {
  try {
    // routerPath is the pre-4.10 name; reading it on newer v4 emits a deprecation warning, so it is a fallback only.
    const options = request.routeOptions;
    const url = options ? options.url : request.routerPath;
    if (typeof url === "string") Object.assign(request.raw, { [routeTag]: url });
  } catch {}
  done();
}
const fastifyInstances = new WeakSet<object>();
function hookFastify(instance: FastifyInstanceLike) {
  if (fastifyInstances.has(instance)) return;
  fastifyInstances.add(instance);
  instance.addHook("onRequest", tagFastifyRoute);
}
function onFastifyInitialization(message: unknown) {
  if (!message || typeof message !== "object" || !("fastify" in message)) return;
  const instance = message.fastify;
  if (!instance || typeof instance !== "object" || !("addHook" in instance)) return;
  if (typeof instance.addHook !== "function") return;
  try {
    hookFastify(instance as FastifyInstanceLike);
  } catch {}
}
const FASTIFY_INITIALIZATION = "fastify.initialization";

/** Behind a proxy the socket peer is the proxy: with trustProxy the client is the first forwarded hop. */
function clientAddress(req: IncomingMessage, trustProxy: boolean): string | undefined {
  const forwarded = trustProxy ? req.headers["x-forwarded-for"] : undefined;
  const first = (Array.isArray(forwarded) ? forwarded[0] : forwarded)?.split(",")[0]?.trim();
  return first || req.socket.remoteAddress;
}
class Agent {
  private readonly storage = new AsyncLocalStorage<Context>();
  private readonly contexts = new WeakMap<IncomingMessage, Context>();
  private readonly authFailures = authFailureTracker();
  private undo?: () => void;
  private control?: Control;
  private ready?: Promise<void>;
  initialize(opts: Options = {}) {
    if (this.ready) return this.ready;
    const control = new Control(opts);
    this.control = control;
    if (opts.autoInstrument !== false) {
      const restore = patchServers((req, res, next) => this.run(req, res, next));
      subscribe(FASTIFY_INITIALIZATION, onFastifyInitialization);
      this.undo = () => {
        unsubscribe(FASTIFY_INITIALIZATION, onFastifyInitialization);
        restore();
      };
    }
    this.ready = control.start().catch(() => {});
    return this.ready;
  }
  status() {
    return (
      this.control?.status() ?? {
        registered: false,
        agentId: undefined,
        evalP50Us: undefined,
        evalP99Us: undefined,
        lastSyncAt: 0,
        lastRejection: undefined,
        cacheError: false,
        activeBundleRevision: 0,
        protectionPaused: false,
        bundleStale: false,
        queueDepth: 0,
        droppedEventsTotal: 0,
        policyCount: 0,
        evaluationErrors: 0,
      }
    );
  }
  async shutdown() {
    this.undo?.();
    this.undo = undefined;
    const old = this.control;
    this.ready = undefined;
    this.control = undefined;
    await old?.stop();
  }
  private run(req: IncomingMessage, res: ServerResponse, next: () => unknown) {
    const control = this.control;
    if (!control) return next();
    const existing = this.contexts.get(req);
    if (existing) return this.storage.run(existing, next);
    const url = req.url ?? "/";
    const separator = url.indexOf("?");
    const path = separator < 0 ? url : url.slice(0, separator);
    const params = new URLSearchParams(separator < 0 ? "" : url.slice(separator + 1));
    const query: Record<string, string> = Object.create(null);
    for (const [key, value] of params) query[key] = value;
    const headers: Record<string, string> = Object.create(null);
    for (const [key, value] of Object.entries(req.headers))
      if (typeof value === "string") headers[key] = value;
    const method = req.method ?? "GET";
    const route = frameworkRoute(req) ?? normalizeRoute(path);
    const bodySize =
      req.headers["content-length"] === undefined ? undefined : Number(req.headers["content-length"]);
    const now = Date.now();
    const ctx: EvaluationContext = {
      now,
      request: {
        method,
        path,
        route,
        bodySize,
        headers,
        query,
        queryKeys: Object.keys(query),
        contentType: req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase(),
        ip: clientAddress(req, control.opts.trustProxy ?? process.env.IMMUNE_TRUST_PROXY === "true"),
      },
      deployment: { id: control.deploymentId, version: control.appVersion },
    };
    const trace = req.headers.traceparent;
    const base: Event = {
      timestamp: now,
      requestId: randomUUID(),
      traceId: typeof trace === "string" ? /^[\da-f]{2}-([\da-f]{32})-/.exec(trace)?.[1] : undefined,
      method,
      normalizedRoute: route,
      deploymentId: control.deploymentId,
      requestSize: bodySize,
    };
    const c: Context = { ctx, req, res, base, start: performance.now() };
    const literal = literalRoute(path);
    if (literal !== route) c.literalRoute = literal;
    // Apps that never call setIdentity still get behavioral sessions: one stable pseudonym
    // per (address, user agent), derived and pseudonymized inside the customer process.
    if (control.pseudonymKey && !base.sessionId) {
      const ids = privateIds({ sessionId: originSessionId(ctx.request.ip, headers["user-agent"]) }, control.pseudonymKey);
      if (ids.sessionId) base.sessionId = ids.sessionId;
    }
    const querySignals = suspiciousQuerySignatures(query);
    if (querySignals.length) c.preSignals = querySignals;
    this.contexts.set(req, c);
    const responseBytes = trackResponseSize(res);
    const finish = () => {
      res.off("finish", finish);
      res.off("close", finish);
      try {
        const partial = {
          ...base,
          normalizedRoute: frameworkRoute(req) ?? base.normalizedRoute,
          statusCode: res.writableFinished ? res.statusCode : 499,
          durationMs: performance.now() - c.start,
          responseSize:
            method === "HEAD" || res.statusCode === 204 || res.statusCode === 304 ? 0 : responseBytes(),
          authorizationOutcome: c.blocked ? ("denied" as const) : base.authorizationOutcome,
        };
        if (control.pseudonymKey) {
          // Risk must be assessed before the event leaves the process: enforcement records
          // carry it, but plain events (the only trace of an attack no policy matched) did not.
          this.score(control, c, { ...partial, businessAction: ctx.operation?.action });
          this.observeAuthFailures(c, partial);
          const session = c.ctx.session;
          const event = {
            ...partial,
            ...(session ? { riskLevel: session.riskLevel, riskScore: session.riskScore } : {}),
            ...(c.signals?.length ? { riskSignals: c.signals } : {}),
          };
          control.exporter.push({ event, contentType: ctx.request.contentType });
        }
      } catch {}
    };
    res.once("finish", finish);
    res.once("close", finish);
    const dispatch = (keys?: string[]) =>
      this.storage.run(c, () => {
        ctx.request.bodyKeys = keys;
        if (this.decide(control, c, "request")) return;
        // Node emits body callbacks from the socket's async resource, outside the listener's context.
        const emit = req.emit;
        const storage = this.storage;
        req.emit = (event: string | symbol, ...args: unknown[]) => {
          if (event === "data" && bodySize === undefined)
            base.requestSize = (base.requestSize ?? 0) + wireSize(args[0]);
          try {
            return storage.run(c, () => Reflect.apply(emit, req, [event, ...args]) as boolean);
          } catch (error) {
            if (error instanceof ImmuneBlockedError) return true;
            throw error;
          }
        };
        try {
          const result = next();
          if (result instanceof Promise)
            return result.catch((err: unknown) => {
              if (!(err instanceof ImmuneBlockedError)) throw err;
            });
          return result;
        } catch (err) {
          if (!(err instanceof ImmuneBlockedError)) throw err;
        }
      });
    if (control.enforcer.inspectBody) return inspectJson(req, control.opts.bodyLimitBytes ?? 65536, dispatch);
    return dispatch();
  }
  wrapListener(fn: Listener) {
    return (req: IncomingMessage, res: ServerResponse) => this.run(req, res, () => fn(req, res));
  }
  expressMiddleware() {
    return (req: IncomingMessage, res: ServerResponse, next: () => void) => {
      this.run(req, res, next);
    };
  }
  fastifyPlugin(): FastifyPlugin {
    const plugin = (instance: FastifyInstanceLike, _options: unknown, done: () => void) => {
      hookFastify(instance);
      done();
    };
    // Without skip-override Fastify encapsulates the plugin and the hook only covers routes declared inside it.
    return Object.assign(plugin, {
      [Symbol.for("skip-override")]: true,
      [Symbol.for("fastify.display-name")]: "@immune/node",
    });
  }
  private score(control: Control, c: Context, event: Event) {
    try {
      const risk = control.scorer?.observe({
        ...event,
        applicationId: control.applicationId,
        tenantId: control.tenantId,
      });
      c.ctx.session = risk ? { riskLevel: risk.level, riskScore: risk.score } : undefined;
      c.signals = this.mergeSignals(c, risk?.signals.slice(0, 16).map((s) => s.code));
    } catch {
      c.ctx.session = undefined;
      c.signals = this.mergeSignals(c);
    }
  }
  private mergeSignals(c: Context, scorerCodes: string[] = []): string[] | undefined {
    const merged = [...new Set([...scorerCodes, ...(c.preSignals ?? [])])].slice(0, 16);
    return merged.length ? merged : undefined;
  }
  private observeAuthFailures(c: Context, event: { normalizedRoute: string; statusCode?: number }) {
    try {
      const sessionId = c.base.sessionId;
      if (!sessionId) return;
      const auth = this.authFailures({
        sessionId,
        route: event.normalizedRoute,
        statusCode: event.statusCode,
        authenticationOutcome: c.base.authenticationOutcome,
        now: Date.now(),
      });
      if (!auth.tripped) return;
      c.preSignals = [...new Set([...(c.preSignals ?? []), "auth-failure-streak"])].slice(0, 16);
      const session = c.ctx.session;
      // A tripped streak is high risk regardless of the baseline: the scorer needs an approved
      // baseline, and brute force has to be visible before any baseline can exist.
      c.ctx.session = { riskLevel: "high", riskScore: Math.max(session?.riskScore ?? 0, 75) };
      c.signals = this.mergeSignals(c);
    } catch {}
  }
  private decide(control: Control, c: Context, hook: Hook) {
    if (c.blocked) return c.blocked;
    c.ctx.now = Date.now();
    const start = performance.now();
    const failClosed = control.opts.failClosedOnContainmentError !== false;
    let decision = control.enforcer.evaluate(c.ctx, hook, failClosed);
    // Dot segments resolve differently per handler: a static file server follows them, a router does not. A rule
    // that blocks either reading of the path blocks the request, so neither form can be used to step around it.
    if (c.literalRoute && !isBlocking(decision)) {
      const canonical = c.ctx.request.route;
      c.ctx.request.route = c.literalRoute;
      const literal = control.enforcer.evaluate(c.ctx, hook, failClosed);
      c.ctx.request.route = canonical;
      if (isBlocking(literal)) decision = literal;
    }
    control.recordTime((performance.now() - start) * 1000);
    const block = !control.paused && isBlocking(decision);
    try {
      const { requestId, method, normalizedRoute, sessionId, userId, role } = c.base;
      for (const m of decision.matches) {
        control.exporter.push({
          record: {
            requestId,
            method,
            normalizedRoute,
            sessionId,
            userId,
            role,
            hook,
            timestamp: c.ctx.now,
            policyId: m.policyId,
            policyRevision: m.revision,
            category: m.category,
            action: m.action,
            mode: control.paused ? "shadow" : m.mode,
            incidentId: m.incidentId,
            enforced: block && m.policyId === decision.policyId,
            riskLevel: c.ctx.session?.riskLevel,
            riskScore: c.ctx.session?.riskScore,
            riskSignals: c.signals,
          },
        });
      }
    } catch {}
    if (block) return blocked(c, decision);
  }
  setIdentity(identity: Identity) {
    const c = this.storage.getStore();
    const control = this.control;
    if (!c || !control) return;
    c.ctx.identity = { ...identity, authenticated: identity.authenticated ?? !!identity.userId };
    c.ctx.request.route = c.base.normalizedRoute = frameworkRoute(c.req) ?? c.base.normalizedRoute;
    if (control.pseudonymKey) {
      const ids = privateIds(
        { userId: identity.userId, sessionId: identity.sessionId, appTenantId: identity.tenantId },
        control.pseudonymKey,
      );
      Object.assign(c.base, {
        userId: ids.userId,
        sessionId: ids.sessionId,
        appTenantId: ids.appTenantId,
        role: identity.role,
        actorType: identity.actorType,
        authenticationOutcome: identity.authenticationOutcome,
      });
      this.score(control, c, { ...c.base, timestamp: Date.now() });
    }
    const error = this.decide(control, c, "identity");
    if (error) throw error;
  }
  protect(action: string, meta: OperationMeta = {}): Result<void, ImmuneBlockedError> {
    const c = this.storage.getStore();
    const control = this.control;
    if (c && control) {
      if (c.blocked) return { ok: false, error: c.blocked };
      c.ctx.operation = {
        action,
        resourceType: meta.resourceType,
        resourceTenantId: meta.resourceTenantId,
        sensitivity: meta.sensitivity,
      };
      c.ctx.request.route = c.base.normalizedRoute = frameworkRoute(c.req) ?? c.base.normalizedRoute;
      const event: Event = {
        ...c.base,
        timestamp: Date.now(),
        businessAction: action,
        resourceType: meta.resourceType,
        sensitivity: meta.sensitivity,
        authorizationOutcome: meta.authorizationOutcome,
      };
      if (control.pseudonymKey) {
        event.resourceId = privateIds({ resourceId: meta.resourceId }, control.pseudonymKey).resourceId;
        this.score(control, c, event);
      }
      const error = this.decide(control, c, "operation");
      if (error) event.authorizationOutcome = "denied";
      if (control.pseudonymKey) control.exporter.push({ event });
      if (error) return { ok: false, error };
    }
    return { ok: true, value: undefined };
  }
  recordBusinessEvent({ action, ...meta }: OperationMeta & { action: string }) {
    const result = this.protect(action, meta);
    if (!result.ok) throw result.error;
  }
}
const key = Symbol.for("@immune/node/agent/v1");
const registry = globalThis as typeof globalThis & { [key]?: Agent };
registry[key] ??= new Agent();
export const immune = registry[key];
