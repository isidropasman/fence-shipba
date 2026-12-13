import { once } from "node:events";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import { createRequire } from "node:module";
import { type EdgeGroups, matchesGroups } from "../src/rules";

interface FakeRequest {
  method: string;
  headers: IncomingMessage["headers"];
  query: Record<string, string>;
  readonly body: unknown;
}
interface FakeResponse {
  setHeader(name: string, value: string): void;
  status(code: number): FakeResponse;
  json(value: unknown): void;
}
type Handler = (req: FakeRequest, res: FakeResponse) => unknown;

const require = createRequire(import.meta.url);

/** The real handlers of the example, so the fake cannot drift from what gets deployed. */
function load(file: string): Handler {
  const loaded: unknown = require(`../../../examples/vercel-edge-target/api/${file}`);
  if (typeof loaded !== "function") throw new Error(`${file} does not export a handler`);
  return (req, res) => loaded(req, res);
}

const notFound = load("not-found.js");
const ROUTES: readonly (readonly [RegExp, Handler])[] = [
  [/^\/api\/health$/, load("health.js")],
  [/^\/api\/invoices$/, load("invoices.js")],
  [/^\/api\/invoices\/export$/, load("invoices/export.js")],
  [/^\/api\/invoices\/(?<id>[^/]+)$/, load("invoices/[id].js")],
  [/^\/api\/login$/, load("login.js")],
  [/^\/api\/products$/, load("products.js")],
  [/^\/api\/admin\/users$/, load("admin/users.js")],
];

interface StoredRule {
  id: string;
  effectiveAt: number;
  value: Record<string, unknown>;
}

const isGroups = (value: unknown): value is EdgeGroups =>
  Array.isArray(value) && value.every((g) => typeof g === "object" && g !== null && "conditions" in g && Array.isArray(g.conditions));

export interface FakeVercelOptions {
  /** Delay between a rule being accepted by the API and the edge enforcing it. */
  propagationMs?: number;
  /** Inserts beyond this many rules are refused with 400, like a plan limit. */
  ruleLimit?: number;
}

export const FAKE_TOKEN = "fake-token-for-tests";

export async function startFakeVercel(options: FakeVercelOptions = {}) {
  const rules: StoredRule[] = [];
  const counters = { app: 0, blocked: 0, inserts: 0, removes: 0 };
  let nextId = 1;

  const api = (req: IncomingMessage, res: ServerResponse, raw: string) => {
    res.setHeader("content-type", "application/json");
    if (req.headers.authorization !== `Bearer ${FAKE_TOKEN}`) return res.writeHead(403).end("{}");
    const url = new URL(req.url ?? "/", "http://fake");
    if (url.pathname === "/v1/security/firewall/config/active" && req.method === "GET")
      return res.end(JSON.stringify({ firewallEnabled: true, rules: rules.map((r) => ({ ...r.value, id: r.id, valid: true })) }));
    if (url.pathname === "/v1/security/firewall/config" && req.method === "PATCH") {
      const body: unknown = JSON.parse(raw);
      if (typeof body !== "object" || body === null || !("action" in body)) return res.writeHead(400).end("{}");
      if (body.action === "rules.insert" && "value" in body && typeof body.value === "object" && body.value !== null) {
        if (rules.length >= (options.ruleLimit ?? Number.POSITIVE_INFINITY)) return res.writeHead(400).end("{}");
        counters.inserts++;
        rules.push({
          id: `rule_${nextId++}`,
          effectiveAt: Date.now() + (options.propagationMs ?? 0),
          value: { ...body.value },
        });
        return res.end("{}");
      }
      if (body.action === "rules.remove" && "id" in body) {
        const at = rules.findIndex((r) => r.id === body.id);
        if (at < 0) return res.writeHead(404).end("{}");
        counters.removes++;
        rules.splice(at, 1);
        return res.end("{}");
      }
    }
    return res.writeHead(404).end("{}");
  };

  const app = (req: IncomingMessage, res: ServerResponse, raw: string) => {
    const url = new URL(req.url ?? "/", "http://fake");
    const method = req.method ?? "GET";
    const edgeRequest = { method, path: url.pathname, userAgent: String(req.headers["user-agent"] ?? "") };
    const now = Date.now();
    const blocked = rules.some(
      (r) => r.effectiveAt <= now && isGroups(r.value.conditionGroup) && matchesGroups(r.value.conditionGroup, edgeRequest),
    );
    if (blocked) {
      counters.blocked++;
      return res.writeHead(403, { "x-vercel-mitigated": "deny", "content-type": "text/plain" }).end("Forbidden");
    }
    counters.app++;
    let handler = notFound;
    let query: Record<string, string> = {};
    for (const [pattern, candidate] of ROUTES) {
      const match = pattern.exec(url.pathname);
      if (!match) continue;
      handler = candidate;
      query = { ...match.groups };
      break;
    }
    const fakeRequest: FakeRequest = {
      method,
      headers: req.headers,
      query,
      get body() {
        return String(req.headers["content-type"] ?? "").startsWith("application/json") ? JSON.parse(raw) : raw;
      },
    };
    const fakeResponse: FakeResponse = {
      setHeader: (name, value) => res.setHeader(name, value),
      status(code) {
        res.statusCode = code;
        return fakeResponse;
      },
      json(value) {
        res.setHeader("content-type", "application/json");
        res.end(method === "HEAD" ? undefined : JSON.stringify(value));
      },
    };
    handler(fakeRequest, fakeResponse);
  };

  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += String(chunk);
    const path = req.url ?? "/";
    if (path.startsWith("/v1/security/") || path.startsWith("/v2/teams/")) api(req, res, raw);
    else app(req, res, raw);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fake server has no port");
  const host = `127.0.0.1:${address.port}`;
  const origin = `http://${host}`;
  const apiFetch: typeof fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    return fetch(`${origin}${url.pathname}${url.search}`, init);
  };
  return {
    origin,
    host,
    rules,
    counters,
    apiFetch,
    close: () => {
      server.closeAllConnections();
      server.close();
    },
  };
}
