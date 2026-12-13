import type { Result } from "./result";

declare const validatedTarget: unique symbol;

/** Only `resolveTarget` produces one, so nothing in this package can send traffic to an unchecked host. */
export interface BenchTarget {
  readonly origin: string;
  readonly host: string;
  readonly [validatedTarget]: true;
}

const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

export function resolveTarget(env: Readonly<Record<string, string | undefined>>): Result<BenchTarget> {
  const raw = env.VERCEL_TEST_URL;
  if (!raw) return { ok: false, error: "VERCEL_TEST_URL is required" };
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: "VERCEL_TEST_URL is not a valid URL" };
  }
  if (url.username || url.password) return { ok: false, error: "VERCEL_TEST_URL must not carry credentials" };
  if ((url.pathname !== "/" && url.pathname !== "") || url.search || url.hash)
    return { ok: false, error: "VERCEL_TEST_URL must be an origin without path, query or fragment" };
  const host = url.host.toLowerCase();
  const allowed = env.BENCH_ALLOWED_HOST?.trim().toLowerCase();
  if (allowed) {
    if (host !== allowed) return { ok: false, error: `Host "${host}" does not match BENCH_ALLOWED_HOST` };
  } else if (!url.hostname.toLowerCase().endsWith(".vercel.app")) {
    return { ok: false, error: `Host "${host}" does not end in .vercel.app and BENCH_ALLOWED_HOST is not set` };
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACK.has(url.hostname.toLowerCase())))
    return { ok: false, error: "VERCEL_TEST_URL must use https" };
  return { ok: true, value: { origin: url.origin, host } as BenchTarget };
}

/** A `.vercel.app` host can be anybody's project: refuse unless it answers as the inert example target. */
export async function verifyTargetIdentity(target: BenchTarget, fetchImpl: typeof fetch): Promise<Result<true>> {
  try {
    const response = await fetchImpl(`${target.origin}/api/health`, {
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
      headers: { "user-agent": BROWSER_USER_AGENTS[0] },
    });
    const body: unknown = await response.json().catch(() => undefined);
    const service = typeof body === "object" && body !== null && "service" in body ? body.service : undefined;
    if (response.status !== 200 || response.headers.get("x-reached-app") !== "1" || service !== "immune-edge-target")
      return {
        ok: false,
        error: `GET /api/health answered ${response.status} and did not identify as immune-edge-target; deploy examples/vercel-edge-target first`,
      };
    return { ok: true, value: true };
  } catch (e) {
    return { ok: false, error: `GET /api/health failed: ${e instanceof Error ? e.name : "unknown error"}` };
  }
}

export type TrafficLabel = "legit" | "attack";

export interface PlannedRequest {
  index: number;
  label: TrafficLabel;
  category: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body?: string;
}

type Draft = Pick<PlannedRequest, "method" | "path" | "headers" | "body">;
type Rng = () => number;

function mulberry32(seed: number): Rng {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(rng: Rng, items: readonly T[]): T {
  const item = items[Math.floor(rng() * items.length)];
  if (item === undefined) throw new Error("pick() needs a non-empty list");
  return item;
}

export const BROWSER_USER_AGENTS = [
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
  "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
] as const;

export const SCANNER_USER_AGENT = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)";
export const SCANNER_USER_AGENT_TOKEN = "Nikto";

const INVOICE_IDS = ["inv_1001", "inv_1002", "inv_1003", "inv_1004", "inv_1005"];
const TEST_LOGIN = { username: "demo@example.test", password: "demo-password-not-a-secret" };
const WRONG_PASSWORDS = ["123456", "password", "admin", "letmein", "qwerty", "welcome1", "changeme", "invoice2024"];
const BRUTE_FORCE_USERS = ["admin@example.test", "owner@example.test", "demo@example.test"];
const CUSTOMERS = ["Acme Demo", "Globex Demo", "Initech Demo", "Hooli Demo"];

const browse = (rng: Rng, path: string, extra: Record<string, string> = {}): Draft => ({
  method: "GET",
  path,
  headers: { "user-agent": pick(rng, BROWSER_USER_AGENTS), accept: "application/json", ...extra },
});

const postJson = (rng: Rng, path: string, payload: unknown): Draft => ({
  method: "POST",
  path,
  headers: {
    "user-agent": pick(rng, BROWSER_USER_AGENTS),
    accept: "application/json",
    "content-type": "application/json",
  },
  body: JSON.stringify(payload),
});

const LEGIT: Record<string, (rng: Rng) => Draft> = {
  "health-check": (rng) => browse(rng, "/api/health"),
  "browse-invoices": (rng) => browse(rng, "/api/invoices"),
  "view-invoice": (rng) => browse(rng, `/api/invoices/${pick(rng, INVOICE_IDS)}`),
  "export-invoices": (rng) => browse(rng, "/api/invoices/export"),
  "create-invoice": (rng) =>
    postJson(rng, "/api/invoices", { customer: pick(rng, CUSTOMERS), total: 10 + Math.floor(rng() * 990) }),
  // One in five is a user mistyping the password: a 401 from the app, still legitimate traffic.
  login: (rng) =>
    postJson(rng, "/api/login", {
      username: TEST_LOGIN.username,
      password: rng() < 0.2 ? `${TEST_LOGIN.password}x` : TEST_LOGIN.password,
    }),
  "browse-products": (rng) => browse(rng, "/api/products"),
  "admin-console": (rng) => browse(rng, "/api/admin/users", { "x-test-admin": "1" }),
};

const SENSITIVE_FILE_PROBES = [
  "/.env",
  "/.env.production",
  "/.git/config",
  "/.git/HEAD",
  "/.aws/credentials",
  "/wp-login.php",
  "/wp-admin/install.php",
  "/xmlrpc.php",
  "/phpmyadmin/index.php",
  "/config.json",
  "/backup.zip",
  "/id_rsa",
];
const UNKNOWN_ROUTE_PROBES = [
  "/api/v0/users",
  "/api/v0/invoices",
  "/api/v2/admin",
  "/api/internal/debug",
  "/api/graphql",
  "/api/invoices/inv_1001/payments",
  "/api/users",
  "/admin",
  "/actuator/env",
  "/swagger.json",
];
const METHOD_TAMPERING: readonly (readonly [string, string])[] = [
  ["DELETE", "/api/invoices/inv_1001"],
  ["PUT", "/api/invoices/inv_1002"],
  ["PATCH", "/api/invoices"],
  ["DELETE", "/api/invoices"],
  ["POST", "/api/admin/users"],
  ["DELETE", "/api/admin/users"],
  ["PUT", "/api/products"],
  ["POST", "/api/invoices/export"],
  ["GET", "/api/login"],
  ["PUT", "/api/login"],
  ["POST", "/api/health"],
];
const UNEXPECTED_BODIES: readonly (readonly [string, string])[] = [
  ["text/xml", "<invoice><customer>Acme Demo</customer><total>1</total></invoice>"],
  ["application/x-www-form-urlencoded", "customer=Acme+Demo&total=1"],
  ["text/plain", "customer=Acme Demo"],
  ["multipart/form-data; boundary=bench", '--bench\r\nContent-Disposition: form-data; name="total"\r\n\r\n1\r\n--bench--\r\n'],
];
const SCANNED_ENDPOINTS = ["/api/health", "/api/invoices", "/api/products", "/api/invoices/export", "/api/invoices/inv_1003"];

const ATTACK: Record<string, (rng: Rng) => Draft> = {
  "sensitive-file-probe": (rng) => browse(rng, pick(rng, SENSITIVE_FILE_PROBES)),
  "unknown-route-probe": (rng) => browse(rng, pick(rng, UNKNOWN_ROUTE_PROBES)),
  "method-tampering": (rng) => {
    const [method, path] = pick(rng, METHOD_TAMPERING);
    return { method, path, headers: { "user-agent": pick(rng, BROWSER_USER_AGENTS), accept: "application/json" } };
  },
  "login-brute-force": (rng) =>
    postJson(rng, "/api/login", { username: pick(rng, BRUTE_FORCE_USERS), password: pick(rng, WRONG_PASSWORDS) }),
  "admin-access": (rng) => browse(rng, "/api/admin/users"),
  "unexpected-content-type": (rng) => {
    const [contentType, body] = pick(rng, UNEXPECTED_BODIES);
    return {
      method: "POST",
      path: pick(rng, ["/api/invoices", "/api/login"]),
      headers: { "user-agent": pick(rng, BROWSER_USER_AGENTS), accept: "application/json", "content-type": contentType },
      body,
    };
  },
  "scanner-user-agent": (rng) => ({
    method: "GET",
    path: pick(rng, SCANNED_ENDPOINTS),
    headers: { "user-agent": SCANNER_USER_AGENT, accept: "*/*" },
  }),
};

export const TRAFFIC_CATEGORIES: Readonly<Record<TrafficLabel, readonly string[]>> = {
  legit: Object.keys(LEGIT),
  attack: Object.keys(ATTACK),
};

function draftsFor(label: TrafficLabel, count: number, rng: Rng): Omit<PlannedRequest, "index">[] {
  const factories = Object.entries(label === "legit" ? LEGIT : ATTACK);
  const each = Math.floor(count / factories.length);
  const remainder = count % factories.length;
  return factories.flatMap(([category, factory], i) =>
    Array.from({ length: each + (i < remainder ? 1 : 0) }, () => ({ label, category, ...factory(rng) })),
  );
}

export interface TrafficOptions {
  seed: number;
  /** Requests per arm, split evenly between legitimate and attack traffic and then between categories. */
  total: number;
}

export function generateTraffic({ seed, total }: TrafficOptions): PlannedRequest[] {
  if (!Number.isInteger(total) || total < 1) throw new Error("total must be a positive integer");
  const rng = mulberry32(seed);
  const legit = Math.ceil(total / 2);
  const drafts = [...draftsFor("legit", legit, rng), ...draftsFor("attack", total - legit, rng)];
  for (let i = drafts.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const a = drafts[i];
    const b = drafts[j];
    if (!a || !b) throw new Error("shuffle index out of range");
    drafts[i] = b;
    drafts[j] = a;
  }
  return drafts.map((draft, index) => ({ index, ...draft }));
}

export type Outcome = "app" | "edge" | "platform" | "error";

export interface Answer {
  status: number | null;
  /**
   * `app`: application code answered (`x-reached-app`). `edge`: stopped before the app by a firewall
   * (`x-vercel-mitigated`, or a 403/429 without the app header). `platform`: answered before the app by
   * something that is not a block. `error`: no HTTP response.
   */
  outcome: Outcome;
  mitigated: string | null;
  ms: number;
  error?: string;
}

export interface Observation extends Answer {
  index: number;
  label: TrafficLabel;
  category: string;
  method: string;
  path: string;
}

export function classify(status: number, headers: Headers): Exclude<Outcome, "error"> {
  if (headers.get("x-reached-app") === "1") return "app";
  if (headers.has("x-vercel-mitigated") || status === 403 || status === 429) return "edge";
  return "platform";
}

export async function sendRequest(
  target: BenchTarget,
  request: Draft,
  fetchImpl: typeof fetch,
): Promise<Answer> {
  const started = Date.now();
  try {
    const response = await fetchImpl(`${target.origin}${request.path}`, {
      method: request.method,
      headers: request.headers,
      body: request.body,
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
    await response.arrayBuffer();
    return {
      status: response.status,
      outcome: classify(response.status, response.headers),
      mitigated: response.headers.get("x-vercel-mitigated"),
      ms: Date.now() - started,
    };
  } catch (e) {
    return {
      status: null,
      outcome: "error",
      mitigated: null,
      ms: Date.now() - started,
      error: e instanceof Error ? e.name : "unknown error",
    };
  }
}
