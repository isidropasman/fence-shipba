import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { inspectJson, patchServers, trackResponseSize, wireSize } from "@immune/instrumentation";
import { isBlocking } from "@immune/policy-engine";
import type { Decision, EvaluationContext, Hook } from "@immune/policy-schema";
import type { Result, TelemetryBatch } from "@immune/shared-types";
import { normalizeRoute, privateIds } from "@immune/telemetry";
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
function frameworkRoute(req: IncomingMessage) {
  const routed = req as IncomingMessage & {
    route?: { path?: unknown };
    baseUrl?: string;
    routeOptions?: { url?: string };
  };
  const route = routed.route?.path ?? routed.routeOptions?.url;
  return typeof route === "string" ? normalizeRoute((routed.baseUrl ?? "") + route) : undefined;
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
    if (opts.autoInstrument !== false) this.undo = patchServers((req, res, next) => this.run(req, res, next));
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
        ip: req.socket.remoteAddress,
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
    const decision = control.enforcer.evaluate(
      c.ctx,
      hook,
      control.opts.failClosedOnContainmentError !== false,
    );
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
