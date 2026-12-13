import { INVOICES_PER_TENANT, type Role, TEST_PASSWORD } from "./data";

/**
 * Scenario drivers. They only speak HTTP to the Ledgerly instance they are given, so the same code runs from the
 * `/__demo/*` control endpoints, from the e2e suites and inside an AppClone sandbox. Local synthetic targets only.
 */
export const MARKER_KEY = "ledgerlyDemoMarker";
export const POLLUTION_BODY = `{"constructor":{"prototype":{"${MARKER_KEY}":true}}}`;

export interface HttpOutcome {
  status: number;
  json: unknown;
  retryAfter: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertLocal(base: string): void {
  const host = new URL(base).hostname;
  if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") {
    throw new Error(`scenario drivers only run against the local demo environment, got ${host}`);
  }
}

export async function call(base: string, method: string, path: string, token?: string, body?: string): Promise<HttpOutcome> {
  assertLocal(base);
  try {
    const response = await fetch(`${base}${path}`, {
      method,
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body,
      signal: AbortSignal.timeout(10_000),
    });
    const text = await response.text();
    let json: unknown = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: response.status, json, retryAfter: response.headers.get("retry-after") };
  } catch {
    return { status: 0, json: null, retryAfter: null };
  }
}

export function isBlockedByImmune(outcome: HttpOutcome): boolean {
  return [401, 403, 429, 503].includes(outcome.status) && isRecord(outcome.json) && outcome.json.error === "request_blocked";
}

export interface LoginResult {
  status: number;
  token: string | null;
  sessionId: string | null;
}

export async function login(base: string, email: string): Promise<LoginResult> {
  const outcome = await call(base, "POST", "/login", undefined, JSON.stringify({ email, password: TEST_PASSWORD }));
  const json = outcome.json;
  return {
    status: outcome.status,
    token: isRecord(json) && typeof json.token === "string" ? json.token : null,
    sessionId: isRecord(json) && typeof json.sessionId === "string" ? json.sessionId : null,
  };
}

export interface StepResult {
  name: string;
  ok: boolean;
  status: number;
  detail?: string;
}

export interface LegitCheckResult {
  pass: boolean;
  steps: StepResult[];
}

/** Deterministic regression suite over the legitimate workflows of every role. */
export async function runLegitCheck(base: string): Promise<LegitCheckResult> {
  const steps: StepResult[] = [];
  const record = (name: string, outcome: HttpOutcome, ok: boolean, detail?: string) => steps.push({ name, ok, status: outcome.status, detail });

  const accountant = await login(base, "accountant@acme.test");
  steps.push({ name: "accountant signs in", ok: accountant.token !== null, status: accountant.status });
  const token = accountant.token ?? "";
  const list = await call(base, "GET", "/invoices", token);
  const items = isRecord(list.json) && Array.isArray(list.json.items) ? list.json.items : [];
  record("accountant lists own invoices", list, list.status === 200 && items.length === INVOICES_PER_TENANT, `${items.length} invoices`);
  const view = await call(base, "GET", "/invoices/inv-acme-001", token);
  record("accountant views an invoice", view, view.status === 200 && isRecord(view.json) && view.json.tenantId === "tenant-acme");
  const exported = await call(base, "POST", "/invoices/export", token, "{}");
  record(
    "accountant exports own tenant",
    exported,
    exported.status === 200 && isRecord(exported.json) && exported.json.tenantId === "tenant-acme" && exported.json.count === INVOICES_PER_TENANT,
  );

  const admin = await login(base, "admin@acme.test");
  const adminToken = admin.token ?? "";
  const settings = await call(base, "GET", "/settings", adminToken);
  record("admin reads settings", settings, settings.status === 200 && isRecord(settings.json) && settings.json.currency === "USD");
  const update = await call(base, "PUT", "/settings", adminToken, JSON.stringify({ notifications: { digest: "daily" }, invoice: { footer: "Regards" } }));
  const notifications = isRecord(update.json) && isRecord(update.json.notifications) ? update.json.notifications : {};
  record("admin updates nested settings", update, update.status === 200 && notifications.digest === "daily" && notifications.email === true);

  const support = await login(base, "support@acme.test");
  const ticket = await call(base, "GET", "/tickets/tic-acme-1", support.token ?? "");
  record("support opens a ticket", ticket, ticket.status === 200);

  const viewer = await login(base, "viewer@acme.test");
  const denied = await call(base, "POST", "/invoices/export", viewer.token ?? "", "{}");
  record("viewer cannot export (application authorization)", denied, denied.status === 403 && !isBlockedByImmune(denied));

  return { pass: steps.every((step) => step.ok), steps };
}

function seeded(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

function pause(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface TrafficResult {
  sessions: number;
  requests: number;
  unexpected: { path: string; status: number }[];
  blockedByImmune: number;
}

/** Mirrors the session shapes of the behavioral fixture (login → list → role step → a few views → occasional export). */
export async function runLegitTraffic(base: string, options: { sessions?: number; seed?: number; thinkMs?: number } = {}): Promise<TrafficResult> {
  const total = Math.min(Math.max(options.sessions ?? 12, 1), 200);
  const thinkMs = Math.min(Math.max(options.thinkMs ?? 25, 0), 2_000);
  const random = seeded(options.seed ?? 31);
  const roles: Role[] = ["accountant", "admin", "support", "viewer"];
  const result: TrafficResult = { sessions: 0, requests: 0, unexpected: [], blockedByImmune: 0 };
  const track = (path: string, outcome: HttpOutcome) => {
    result.requests++;
    if (isBlockedByImmune(outcome)) result.blockedByImmune++;
    if (outcome.status !== 200) result.unexpected.push({ path, status: outcome.status });
  };
  for (let index = 0; index < total; index++) {
    const role = roles[Math.floor(random() * roles.length)] ?? "viewer";
    const tenant = random() < 0.5 ? "acme" : "globex";
    const session = await login(base, `${role}@${tenant}.test`);
    result.requests++;
    result.sessions++;
    if (!session.token) {
      result.unexpected.push({ path: "/login", status: session.status });
      continue;
    }
    track("/invoices", await call(base, "GET", "/invoices", session.token));
    if (role === "admin") track("/settings", await call(base, "GET", "/settings", session.token));
    if (role === "support") track("/tickets/:id", await call(base, "GET", `/tickets/tic-${tenant}-${1 + Math.floor(random() * 8)}`, session.token));
    const reads = 2 + Math.floor(random() * 7);
    for (let read = 0; read < reads; read++) {
      await pause(thinkMs);
      const id = `inv-${tenant}-${String(1 + Math.floor(random() * INVOICES_PER_TENANT)).padStart(3, "0")}`;
      track("/invoices/:id", await call(base, "GET", `/invoices/${id}`, session.token));
    }
    if ((role === "accountant" || role === "admin") && random() < 0.18) {
      await pause(thinkMs);
      track("/invoices/export", await call(base, "POST", "/invoices/export", session.token, "{}"));
    }
  }
  return result;
}

export interface PollutionResult {
  advisory: "GHSA-jf85-cpcp-j695";
  httpStatus: number;
  blockedByImmune: boolean;
  markerBefore: boolean;
  markerAfter: boolean;
  /** True only when this run flipped the marker. */
  reproduced: boolean;
}

/** Demo A controlled test: sends the advisory's documented triggering body and reads a harmless marker. */
export async function runPrototypePollution(base: string, readMarker: () => Promise<boolean>): Promise<PollutionResult> {
  const admin = await login(base, "admin@acme.test");
  const markerBefore = await readMarker();
  const outcome = await call(base, "PUT", "/settings", admin.token ?? "", POLLUTION_BODY);
  const markerAfter = await readMarker();
  return {
    advisory: "GHSA-jf85-cpcp-j695",
    httpStatus: outcome.status,
    blockedByImmune: isBlockedByImmune(outcome),
    markerBefore,
    markerAfter,
    reproduced: !markerBefore && markerAfter,
  };
}

export interface AnomalousSessionResult {
  sessionId: string | null;
  requests: number;
  statuses: Record<string, number>;
  /** 1-based index of the first request Immune intervened on, or null. */
  firstInterventionAt: number | null;
  exportsAttempted: number;
  exportsSucceeded: number;
  recordsExported: number;
}

/** Demo B: valid credentials, no listing step, machine-speed enumeration with misses, then repeated bulk exports. */
export async function runAnomalousSession(base: string, options: { reads?: number; exports?: number } = {}): Promise<AnomalousSessionResult> {
  const reads = Math.min(Math.max(options.reads ?? 45, 1), 300);
  const exports = Math.min(Math.max(options.exports ?? 4, 1), 20);
  const session = await login(base, "accountant@acme.test");
  const result: AnomalousSessionResult = {
    sessionId: session.sessionId,
    requests: 1,
    statuses: {},
    firstInterventionAt: null,
    exportsAttempted: 0,
    exportsSucceeded: 0,
    recordsExported: 0,
  };
  const track = (outcome: HttpOutcome) => {
    result.requests++;
    result.statuses[String(outcome.status)] = (result.statuses[String(outcome.status)] ?? 0) + 1;
    if (result.firstInterventionAt === null && isBlockedByImmune(outcome)) result.firstInterventionAt = result.requests;
  };
  const token = session.token ?? "";
  for (let index = 1; index <= reads; index++) {
    track(await call(base, "GET", `/invoices/inv-acme-${String(index + 30).padStart(3, "0")}`, token));
  }
  for (let index = 0; index < exports; index++) {
    const outcome = await call(base, "POST", "/invoices/export", token, "{}");
    track(outcome);
    result.exportsAttempted++;
    if (outcome.status === 200 && isRecord(outcome.json) && typeof outcome.json.count === "number") {
      result.exportsSucceeded++;
      result.recordsExported += outcome.json.count;
    }
  }
  return result;
}

export interface CrossTenantResult {
  httpStatus: number;
  /** The caller received another tenant's invoices. */
  violated: boolean;
  disclosedRecords: number;
  blockedByImmune: boolean;
  retryAfter: string | null;
  unaffectedEndpointStatus: number;
}

/** Demo C: an Acme accountant asks the export endpoint for Globex's invoices. */
export async function runCrossTenantExport(base: string): Promise<CrossTenantResult> {
  const session = await login(base, "accountant@acme.test");
  const token = session.token ?? "";
  const outcome = await call(base, "POST", "/invoices/export", token, JSON.stringify({ tenantId: "tenant-globex" }));
  const violated = outcome.status === 200 && isRecord(outcome.json) && outcome.json.tenantId === "tenant-globex";
  const unaffected = await call(base, "GET", "/invoices", token);
  return {
    httpStatus: outcome.status,
    violated,
    disclosedRecords: violated && isRecord(outcome.json) && typeof outcome.json.count === "number" ? outcome.json.count : 0,
    blockedByImmune: isBlockedByImmune(outcome),
    retryAfter: outcome.retryAfter,
    unaffectedEndpointStatus: unaffected.status,
  };
}
