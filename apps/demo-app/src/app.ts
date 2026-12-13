import { randomBytes } from "node:crypto";
import express, { type ErrorRequestHandler, type Express, type NextFunction, type Request, type RequestHandler, type Response } from "express";
import lodash from "lodash";
import { type AccessLogOptions, accessLog } from "./access-log";
import { type Invoice, type Role, type Store, TEST_PASSWORD, USERS, type User, createStore } from "./data";
import { immune, isImmuneBlock } from "./immune";
import { renderHome } from "./ui";

/** Key the controlled Demo A test writes. Nothing in the application reads it; it only proves the write happened. */
export const MARKER_KEY = "ledgerlyDemoMarker";

export interface AppConfig {
  variant: "protected" | "unprotected";
  /** Remediated build: the export endpoint enforces the tenant boundary. */
  fixed: boolean;
  appVersion: string;
  deploymentId: string;
  /** Emits one access log record per request when set. */
  accessLog?: AccessLogOptions;
}

export interface Counters {
  requests: number;
  logins: number;
  exportsTotal: number;
  crossTenantExports: number;
  crossTenantRecordsDisclosed: number;
  settingsUpdates: number;
  blockedByImmune: number;
}

interface Session {
  id: string;
  user: User;
}

export interface AppState {
  config: AppConfig;
  store: Store;
  sessions: Map<string, Session>;
  counters: Counters;
}

function emptyCounters(): Counters {
  return { requests: 0, logins: 0, exportsTotal: 0, crossTenantExports: 0, crossTenantRecordsDisclosed: 0, settingsUpdates: 0, blockedByImmune: 0 };
}

export function markerPolluted(): boolean {
  const fresh: Record<string, unknown> = {};
  return fresh[MARKER_KEY] !== undefined;
}

export function resetState(state: AppState): void {
  state.store = createStore();
  state.sessions.clear();
  state.counters = emptyCounters();
  Reflect.deleteProperty(Object.prototype, MARKER_KEY);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sessionOf(res: Response): Session {
  const session: unknown = res.locals.session;
  if (!isRecord(session) || !isRecord(session.user)) throw new Error("authenticated route reached without a session");
  return session as unknown as Session;
}

function allow(...roles: Role[]): RequestHandler {
  return (_req, res, next) => {
    if (roles.includes(sessionOf(res).user.role)) return next();
    res.status(403).json({ error: "forbidden" });
  };
}

export function createApp(config: AppConfig): { app: Express; state: AppState } {
  const state: AppState = { config, store: createStore(), sessions: new Map(), counters: emptyCounters() };
  const app = express();
  app.disable("x-powered-by");
  if (config.accessLog) app.use(accessLog(config.accessLog));
  app.use(express.json({ limit: "64kb" }));
  app.use((_req, _res, next) => {
    state.counters.requests++;
    next();
  });

  app.get("/", (_req, res) => {
    res.type("html").send(renderHome(config));
  });
  app.get("/healthz", (_req, res) => {
    res.json({ status: "ok", app: "ledgerly", version: config.appVersion, deploymentId: config.deploymentId });
  });

  app.post("/login", (req, res) => {
    const body: unknown = req.body;
    const email = isRecord(body) && typeof body.email === "string" ? body.email : "";
    const password = isRecord(body) && typeof body.password === "string" ? body.password : "";
    const user = USERS.find((candidate) => candidate.email === email);
    if (!user || password !== TEST_PASSWORD) {
      res.status(401).json({ error: "invalid_credentials" });
      return;
    }
    const token = `lg_${randomBytes(18).toString("hex")}`;
    const session: Session = { id: `sess_${randomBytes(8).toString("hex")}`, user };
    state.sessions.set(token, session);
    state.counters.logins++;
    immune.setIdentity({
      authenticated: true,
      userId: user.id,
      sessionId: session.id,
      role: user.role,
      tenantId: user.tenantId,
      actorType: "human",
      authenticationOutcome: "success",
    });
    immune.recordBusinessEvent({ action: "login", sensitivity: "low" });
    res.json({ token, sessionId: session.id, user });
  });

  const authenticate: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
    const header = req.headers.authorization ?? "";
    const session = header.startsWith("Bearer ") ? state.sessions.get(header.slice(7)) : undefined;
    if (!session) {
      res.status(401).json({ error: "unauthenticated" });
      return;
    }
    res.locals.session = session;
    immune.setIdentity({
      authenticated: true,
      userId: session.user.id,
      sessionId: session.id,
      role: session.user.role,
      tenantId: session.user.tenantId,
      actorType: "human",
    });
    next();
  };

  app.get("/me", authenticate, (_req, res) => {
    res.json({ user: sessionOf(res).user });
  });

  app.get("/invoices", authenticate, (_req, res) => {
    const { user } = sessionOf(res);
    immune.recordBusinessEvent({ action: "list", resourceType: "invoice", resourceTenantId: user.tenantId, sensitivity: "low" });
    const items = [...state.store.invoices.values()].filter((invoice) => invoice.tenantId === user.tenantId);
    res.json({ items: items.map(({ id, customer, amountCents, status }) => ({ id, customer, amountCents, status })) });
  });

  app.get("/invoices/preview", authenticate, (_req, res) => {
    const { user } = sessionOf(res);
    immune.recordBusinessEvent({ action: "preview", resourceType: "invoice", resourceTenantId: user.tenantId, sensitivity: "low" });
    const first = [...state.store.invoices.values()].find((invoice) => invoice.tenantId === user.tenantId);
    res.json({ preview: first ? `Invoice ${first.id} for ${first.customer}` : null });
  });

  app.post("/invoices/export", authenticate, allow("accountant", "admin"), (req, res) => {
    const { user } = sessionOf(res);
    const body: unknown = req.body;
    const requested = isRecord(body) && typeof body.tenantId === "string" ? body.tenantId : user.tenantId;
    if (config.fixed && requested !== user.tenantId) {
      immune.recordBusinessEvent({ action: "export", resourceType: "invoice", resourceTenantId: requested, sensitivity: "high", authorizationOutcome: "denied" });
      res.status(403).json({ error: "forbidden" });
      return;
    }
    immune.recordBusinessEvent({ action: "export", resourceType: "invoice", resourceTenantId: requested, sensitivity: "high" });
    // Controlled Demo C weakness (affected build only): `requested` is trusted without comparing it to the caller's tenant.
    const invoices: Invoice[] = [...state.store.invoices.values()].filter((invoice) => invoice.tenantId === requested);
    state.counters.exportsTotal++;
    if (requested !== user.tenantId) {
      state.counters.crossTenantExports++;
      state.counters.crossTenantRecordsDisclosed += invoices.length;
    }
    res.json({ tenantId: requested, count: invoices.length, invoices });
  });

  app.get("/invoices/:id", authenticate, (req, res) => {
    const { user } = sessionOf(res);
    const id = String(req.params.id);
    immune.recordBusinessEvent({ action: "view", resourceType: "invoice", resourceId: id, resourceTenantId: user.tenantId, sensitivity: "low" });
    const invoice = state.store.invoices.get(id);
    if (!invoice || invoice.tenantId !== user.tenantId) {
      res.status(404).json({ error: "not_found" });
      return;
    }
    res.json(invoice);
  });

  app.get("/tickets/:id", authenticate, allow("support", "admin"), (req, res) => {
    const { user } = sessionOf(res);
    const id = String(req.params.id);
    immune.recordBusinessEvent({ action: "ticket", resourceType: "ticket", resourceId: id, resourceTenantId: user.tenantId, sensitivity: "low" });
    const ticket = state.store.tickets.get(id);
    if (!ticket || ticket.tenantId !== user.tenantId) {
      res.status(404).json({ error: "not_found" });
      return;
    }
    res.json(ticket);
  });

  app.get("/settings", authenticate, allow("admin"), (_req, res) => {
    const { user } = sessionOf(res);
    immune.recordBusinessEvent({ action: "settings", resourceType: "settings", resourceTenantId: user.tenantId, sensitivity: "low" });
    res.json(state.store.settings.get(user.tenantId) ?? {});
  });

  app.put("/settings", authenticate, allow("admin"), (req, res) => {
    const { user } = sessionOf(res);
    const body: unknown = req.body;
    if (!isRecord(body)) {
      res.status(400).json({ error: "invalid_body" });
      return;
    }
    immune.recordBusinessEvent({ action: "settings-update", resourceType: "settings", resourceTenantId: user.tenantId, sensitivity: "medium" });
    // Controlled Demo A weakness: lodash 4.17.11 `defaultsDeep` on an untrusted JSON body (GHSA-jf85-cpcp-j695 / CVE-2019-10744).
    const merged: Record<string, unknown> = lodash.defaultsDeep({}, body, state.store.settings.get(user.tenantId) ?? {});
    state.store.settings.set(user.tenantId, merged);
    state.counters.settingsUpdates++;
    res.json(merged);
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "not_found" });
  });

  const onError: ErrorRequestHandler = (error, _req, res, _next) => {
    if (isImmuneBlock(error)) {
      // The agent already wrote the generic blocked response; nothing application-specific may be added to it.
      state.counters.blockedByImmune++;
      if (!res.headersSent) res.status(403).json({ error: "request_blocked" });
      return;
    }
    if (res.headersSent) return;
    const status = isRecord(error) && typeof error.status === "number" ? error.status : 500;
    res.status(status).json({ error: status === 500 ? "internal_error" : "bad_request" });
  };
  app.use(onError);

  return { app, state };
}
