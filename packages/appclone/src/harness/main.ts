import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { type Server, createServer } from "node:http";
import type { ExpectedProperty, ReplayCheck, ReplayEnvelope, ReplayRequest } from "../envelope";
import { type EnvelopeOutcome, type HarnessAgentPlan, type HarnessPlan, type HarnessResult, PLAN_ENV, type PropertyOutcome, RESULT_PREFIX } from "./protocol";

/**
 * Runs INSIDE the sandbox. It starts the application under test, optionally a loopback stand-in for the control
 * plane's agent-facing API (so the real runtime agent can fetch and verify a locally signed bundle with no network),
 * replays the envelopes and prints one result line. Node builtins only: it is bundled into a single file.
 */
interface Observed {
  status: number;
  json: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function atPath(value: unknown, path: string): unknown {
  let current: unknown = value;
  for (const part of path.split(".")) {
    if (!isRecord(current) || !Object.hasOwn(current, part)) return undefined;
    current = current[part];
  }
  return current;
}

function checkHolds(check: ReplayCheck, observed: Observed): boolean {
  if (check.status && !check.status.includes(observed.status)) return false;
  if (check.notStatus?.includes(observed.status)) return false;
  if (check.jsonPath !== undefined) {
    const actual = atPath(observed.json, check.jsonPath);
    if (check.equals !== undefined && actual !== check.equals) return false;
    if (check.notEquals !== undefined && actual === check.notEquals) return false;
  }
  return true;
}

function readBody(req: import("node:http").IncomingMessage): Promise<unknown> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size <= 1_000_000) chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        resolve(null);
      }
    });
    req.on("error", () => resolve(null));
  });
}

function startControlPlaneStandIn(plan: HarnessAgentPlan, result: HarnessResult): Promise<Server> {
  const pseudonymKey = randomBytes(32).toString("hex");
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const send = (status: number, body?: unknown) => {
      res.statusCode = status;
      if (body === undefined) return res.end();
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(body));
    };
    if (req.headers.authorization !== `Bearer ${plan.apiKey}`) return send(401, { error: { code: "unauthorized", message: "unauthorized" } });
    void readBody(req).then((body) => {
      if (req.method === "POST" && url.pathname === "/v1/agents/register") {
        result.agent.registered = true;
        return send(200, { agentId: "appclone-agent", tenantId: plan.tenantId, pollIntervalMs: 250, telemetryFlushMs: 500, heartbeatMs: 60_000, pseudonymKey, trustedKeys: plan.trustedKeys });
      }
      if (req.method === "GET" && url.pathname === "/v1/policy-bundles/current") {
        const after = Number.parseInt(url.searchParams.get("after") ?? "0", 10) || 0;
        return plan.revision > after ? send(200, plan.signedBundle) : send(204);
      }
      if (req.method === "POST" && url.pathname === "/v1/policy-bundles/ack") {
        if (isRecord(body) && typeof body.revision === "number" && typeof body.status === "string") {
          result.agent.acks.push({ revision: body.revision, status: body.status, reason: typeof body.reason === "string" ? body.reason : undefined });
        }
        return send(204);
      }
      if (req.method === "POST" && url.pathname === "/v1/telemetry") {
        const enforcement = isRecord(body) && Array.isArray(body.enforcement) ? body.enforcement.length : 0;
        result.agent.enforcementRecords += enforcement;
        return send(202, { accepted: { events: 0, enforcement, endpoints: 0 }, droppedEvents: 0 });
      }
      if (req.method === "POST" && url.pathname === "/v1/agents/heartbeat") return send(204);
      return send(404, { error: { code: "not_found", message: "not found" } });
    });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(plan.stubPort, "127.0.0.1", () => resolve(server));
  });
}

async function http(base: string, request: ReplayRequest, token: string | undefined, timeoutMs: number): Promise<Observed> {
  try {
    const response = await fetch(`${base}${request.path}`, {
      method: request.method,
      headers: { ...(request.body === undefined ? {} : { "content-type": request.contentType ?? "application/json" }), ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: request.body,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await response.text();
    try {
      return { status: response.status, json: JSON.parse(text) };
    } catch {
      return { status: response.status, json: null };
    }
  } catch {
    return { status: 0, json: null };
  }
}

async function waitFor(check: () => Promise<boolean> | boolean, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check()) return true;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return false;
}

async function replay(plan: HarnessPlan, envelope: ReplayEnvelope): Promise<EnvelopeOutcome> {
  const outcome: EnvelopeOutcome = { id: envelope.id, staged: true, requests: [], properties: [], problems: [] };
  const bases = { app: `http://127.0.0.1:${plan.app.appPort}`, control: `http://127.0.0.1:${plan.app.controlPort}` };
  const observed = new Map<string, Observed>();
  const tokens = new Map<string, string>();
  const run = async (request: ReplayRequest, setup: boolean) => {
    let token: string | undefined;
    if (request.identity) {
      token = tokens.get(request.identity);
      const identity = envelope.testIdentities.find((candidate) => candidate.name === request.identity);
      if (!token && identity) {
        const login = await http(bases.app, { id: `login:${identity.name}`, target: "app", method: "POST", path: identity.login.path, body: identity.login.body }, undefined, plan.requestTimeoutMs);
        const value = atPath(login.json, identity.login.tokenJsonPath);
        outcome.requests.push({ id: `login:${identity.name}`, status: login.status });
        if (typeof value === "string") {
          token = value;
          tokens.set(identity.name, value);
        } else {
          outcome.staged = false;
          outcome.problems.push(`test identity ${identity.name} could not sign in (status ${login.status})`);
        }
      }
    }
    const response = await http(bases[request.target], request, token, plan.requestTimeoutMs);
    observed.set(request.id, response);
    outcome.requests.push({ id: request.id, status: response.status });
    if (response.status === 0) outcome.problems.push(`request ${request.id} got no response`);
    if (setup && (response.status === 0 || response.status >= 400)) {
      outcome.staged = false;
      outcome.problems.push(`setup request ${request.id} failed with status ${response.status}`);
    }
  };
  for (const request of envelope.syntheticState) await run(request, true);
  for (const request of envelope.priorEvents) await run(request, true);
  for (const request of envelope.requests) await run(request, false);

  const evaluate = (kind: PropertyOutcome["kind"], property: ExpectedProperty) => {
    const response = observed.get(property.requestId);
    if (!response || response.status === 0) {
      outcome.staged = false;
      outcome.problems.push(`property ${property.id} has no observation`);
      return;
    }
    outcome.properties.push({
      id: property.id,
      kind,
      description: property.description,
      holds: property.holdsWhen.every((check) => checkHolds(check, response)),
      observed: `status ${response.status}`,
    });
  };
  for (const property of envelope.expectedSecurityProperties) evaluate("security", property);
  for (const property of envelope.expectedBehavior) evaluate("behavior", property);
  return outcome;
}

async function main(): Promise<void> {
  const result: HarnessResult = { appStarted: false, agent: { requested: false, registered: false, acks: [], enforcementRecords: 0 }, envelopes: [], problems: [] };
  let child: ChildProcess | undefined;
  let standIn: Server | undefined;
  try {
    const plan = JSON.parse(Buffer.from(process.env[PLAN_ENV] ?? "", "base64").toString("utf8")) as HarnessPlan;
    const env: Record<string, string | undefined> = { PATH: process.env.PATH, HOME: process.env.HOME, ...plan.app.env, PORT: String(plan.app.appPort), CONTROL_PORT: String(plan.app.controlPort) };
    if (plan.agent) {
      result.agent.requested = true;
      standIn = await startControlPlaneStandIn(plan.agent, result);
      env.IMMUNE_CONTROL_PLANE_URL = `http://127.0.0.1:${plan.agent.stubPort}`;
      env.IMMUNE_API_KEY = plan.agent.apiKey;
      env.IMMUNE_APP_ID = plan.agent.applicationId;
      env.NODE_OPTIONS = plan.agent.nodeOptions;
    }
    const [command, ...args] = plan.app.command;
    if (!command) throw new Error("empty application command");
    child = spawn(command, args, { env, stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderr.length < 4000) stderr += chunk.toString("utf8");
    });
    const ready = { id: "ready", target: "app", method: "GET", path: plan.app.readyPath } satisfies ReplayRequest;
    result.appStarted = await waitFor(async () => (await http(`http://127.0.0.1:${plan.app.appPort}`, ready, undefined, 1000)).status === 200, plan.startTimeoutMs);
    if (!result.appStarted) result.problems.push(`application did not become ready: ${stderr.slice(0, 1000)}`);
    if (result.appStarted && plan.agent) {
      const revision = plan.agent.revision;
      const active = await waitFor(() => result.agent.acks.some((ack) => ack.revision === revision && (ack.status === "active" || ack.status === "enforcement-verified")), plan.startTimeoutMs);
      if (!active) result.problems.push("runtime agent never acknowledged the candidate bundle as active");
    }
    if (result.appStarted) for (const envelope of plan.envelopes) result.envelopes.push(await replay(plan, envelope));
    if (plan.agent) await new Promise((resolve) => setTimeout(resolve, 800));
  } catch (error) {
    result.problems.push(error instanceof Error ? error.message : "harness failure");
  } finally {
    child?.kill("SIGKILL");
    standIn?.close();
  }
  process.stdout.write(`${RESULT_PREFIX}${JSON.stringify(result)}\n`);
  process.exit(0);
}

void main();
