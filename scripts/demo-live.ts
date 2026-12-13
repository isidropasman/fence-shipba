/**
 * Operator script for the live firewall demo (docs/getting-started/demo-live.md). Every request it sends is a
 * real HTTP request to the hostname given to `setup`; nothing here writes log entries, findings or rules itself.
 *
 *   setup    create a fresh application, its origin log drain, connect Cloudflare / GitHub / Slack from the
 *            environment, set the demo's authority grants, publish the repository's endpoint inventory
 *   traffic  ordinary browsing against the application until interrupted (also the detector's warm-up)
 *   attack   scanner burst with its own user agent on sensitive paths; prints who answered each request
 *   exposure ask the control plane to read the repository's lockfile and match advisories
 *   status   baseline progress, proposals, firewall rules and quarantines of the demo application
 *   reset    revoke the demo's policies (which removes their firewall rules) and delete its log drain
 *
 * State (application id, drain URL and secret, hostname) lives in .immune/demo-live.json, mode 0600, untracked.
 */
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const STATE_FILE = resolve(root, ".immune/demo-live.json");
const SCANNER_USER_AGENT = "immune-demo-scanner/1.0";
const BROWSERS = [
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
];
const SCANNER_PATHS = ["/.env", "/.git/config", "/wp-login.php", "/admin", "/.aws/credentials", "/phpmyadmin/", "/xmlrpc.php", "/admin/users", "/.env.production", "/wp-admin/install.php"];
/** Hard ceilings: this script only ever talks to the operator's own hostname, and never faster than this. */
const MAX_RATE = 20;
const MAX_ATTACK_SECONDS = 120;

interface State {
  controlPlaneUrl: string;
  applicationId: string;
  agentKey: string;
  host: string;
  drainId: string;
  drainUrl: string;
  drainSecret: string;
  windowSeconds: number;
  repository: string | null;
}

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const die = (message: string): never => {
  process.stderr.write(`${message}\n`);
  process.exit(1);
};
/** A rehearsal on this machine has no firewall in front; everything else goes through the public hostname. */
const isLocal = (host: string): boolean => /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
const originOf = (host: string): string => `${isLocal(host) ? "http" : "https"}://${host}`;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const clock = (): string => new Date().toISOString().slice(11, 23);
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const field = (v: unknown, ...path: string[]): unknown => path.reduce<unknown>((at, key) => (isRecord(at) ? at[key] : undefined), v);
const text = (v: unknown, ...path: string[]): string => {
  const value = field(v, ...path);
  return typeof value === "string" ? value : die(`unexpected answer: missing ${path.join(".")}`);
};
const list = (v: unknown, ...path: string[]): unknown[] => {
  const value = field(v, ...path);
  return Array.isArray(value) ? value : [];
};

function readState(): State {
  if (!existsSync(STATE_FILE)) return die(`no demo state at ${STATE_FILE}: run "setup" first`);
  const parsed: unknown = JSON.parse(readFileSync(STATE_FILE, "utf8"));
  if (!isRecord(parsed)) return die("demo state is unreadable: run setup again");
  return {
    controlPlaneUrl: text(parsed, "controlPlaneUrl"),
    applicationId: text(parsed, "applicationId"),
    agentKey: text(parsed, "agentKey"),
    host: text(parsed, "host"),
    drainId: text(parsed, "drainId"),
    drainUrl: text(parsed, "drainUrl"),
    drainSecret: text(parsed, "drainSecret"),
    windowSeconds: Number(field(parsed, "windowSeconds")) || 10,
    repository: typeof parsed.repository === "string" ? parsed.repository : null,
  };
}

function api(controlPlaneUrl: string) {
  const token = process.env.IMMUNE_USER_TOKEN ?? die("IMMUNE_USER_TOKEN is not set (set -a; . ./.env.generated; set +a)");
  return async (method: string, path: string, body?: unknown): Promise<Result<unknown, { status: number; body: unknown }>> => {
    const res = await fetch(`${controlPlaneUrl}${path}`, { method, headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(60_000) });
    const raw = await res.text();
    let parsed: unknown = null;
    try {
      parsed = raw ? JSON.parse(raw) : null;
    } catch {
      parsed = raw;
    }
    return res.ok ? { ok: true, value: parsed } : { ok: false, error: { status: res.status, body: parsed } };
  };
}
const must = <T>(what: string, r: Result<T, { status: number; body: unknown }>): T => (r.ok ? r.value : die(`${what} failed: ${r.error.status} ${JSON.stringify(r.error.body)}`));

async function setup(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { host: { type: "string" }, "repo-dir": { type: "string" }, repository: { type: "string" }, "window-seconds": { type: "string", default: "10" }, "ask-before-blocking": { type: "boolean", default: false } } });
  const host = values.host ?? die("--host <hostname of the application behind the firewall> is required");
  if (!/^[a-z0-9.-]+(:\d+)?$/.test(host)) die("--host must be a bare hostname (or localhost:<port> for a rehearsal without the tunnel)");
  const controlPlaneUrl = process.env.IMMUNE_CONTROL_PLANE_URL ?? "http://localhost:4100";
  const call = api(controlPlaneUrl);
  const windowSeconds = Number(values["window-seconds"]);
  mkdirSync(dirname(STATE_FILE), { recursive: true });

  const created = must("create application", await call("POST", "/v1/applications", { name: `Ledgerly demo ${new Date().toISOString().slice(0, 19)}`, slug: `ledgerly-${Date.now().toString(36)}` }));
  const applicationId = text(created, "application", "id");
  const agentKey = text(created, "agentKey");
  out(`application ${applicationId}`);

  const drain = must("register log drain", await call("POST", "/v1/integrations/origin/log-drains", { applicationId, label: `Ledgerly access log (${host})`, detector: { windowSeconds, proposeKinds: ["user-agent"], autoSubmit: true } }));
  out(`log drain ${text(drain, "drain", "id")} (${windowSeconds}s windows, user-agent proposals, submitted for review as found)`);

  const env = process.env;
  if (env.CLOUDFLARE_TOKEN && env.CLOUDFLARE_ZONE_ID && !isLocal(host)) {
    must("connect cloudflare", await call("POST", "/v1/integrations/cloudflare/connect", { config: { token: env.CLOUDFLARE_TOKEN, zoneId: env.CLOUDFLARE_ZONE_ID, hostnames: host, applicationId } }));
    const status = must("cloudflare status", await call("GET", "/v1/integrations/cloudflare/status"));
    out(`cloudflare connected, rules confined to ${host}; token permissions seen: ${JSON.stringify(field(status, "capabilities", "permissions") ?? field(status, "error"))}`);
  } else out("cloudflare NOT connected (CLOUDFLARE_TOKEN / CLOUDFLARE_ZONE_ID unset, or a local host): rules will exist only in Immune");

  const repository = values.repository ?? null;
  if (env.GITHUB_TOKEN && repository) {
    must("connect github", await call("POST", "/v1/integrations/github/connect", { config: { token: env.GITHUB_TOKEN, repository, applicationId } }));
    out(`github connected to ${repository}`);
  } else out("github NOT connected (GITHUB_TOKEN or --repository missing): no endpoint analysis and no pull request");

  if (env.SLACK_BOT_TOKEN && env.SLACK_SIGNING_SECRET && env.SLACK_CHANNEL) {
    must("connect slack", await call("POST", "/v1/integrations/slack/connect", { config: { botToken: env.SLACK_BOT_TOKEN, signingSecret: env.SLACK_SIGNING_SECRET, channel: env.SLACK_CHANNEL, approverSlackUserIds: env.SLACK_APPROVER_IDS ?? "" } }));
    out(`slack connected to ${env.SLACK_CHANNEL}; approvers: ${env.SLACK_APPROVER_IDS || "none (nobody can approve from Slack)"}`);
  } else out("slack NOT connected (SLACK_BOT_TOKEN / SLACK_SIGNING_SECRET / SLACK_CHANNEL unset): messages go to the local outbox");

  // Standing grants a customer would give explicitly. Without --ask-before-blocking the quarantine needs no click.
  const matrix = { "apply-external-waf-policies": { mode: "automatic" }, "create-pull-requests": { mode: "automatic" }, ...(values["ask-before-blocking"] ? {} : { "block-endpoints": { mode: "automatic" } }) };
  must("set authority", await call("PUT", "/v1/authority", { applicationId, matrix }));
  out(`authority: ${Object.keys(matrix).join(", ")} = automatic`);

  if (values["repo-dir"] && repository) {
    const dir = resolve(values["repo-dir"]);
    const manifest = resolve(root, ".immune/demo-live-manifest.json");
    const commit = execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    const cli = ["--filter", "@immune/repo-inventory", "exec", "tsx", "src/cli.ts"];
    execFileSync("pnpm", [...cli, "scan", dir, "--out", manifest], { cwd: root, stdio: "inherit" });
    execFileSync("pnpm", [...cli, "publish", manifest, "--application-id", applicationId, "--control-plane-url", controlPlaneUrl, "--commit", commit, "--ref", "refs/heads/main", "--repository", repository], { cwd: root, stdio: "inherit", env: { ...env, IMMUNE_API_KEY: agentKey } });
    out(`endpoint inventory of ${repository}@${commit.slice(0, 7)} published`);
  }

  const state: State = { controlPlaneUrl, applicationId, agentKey, host, drainId: text(drain, "drain", "id"), drainUrl: text(drain, "ingestUrl"), drainSecret: text(drain, "secret"), windowSeconds, repository };
  writeFileSync(STATE_FILE, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  chmodSync(STATE_FILE, 0o600);
  out(`\nstate written to ${STATE_FILE}\nstart the application with:\n  eval "$(pnpm exec tsx scripts/demo-live.ts app-env)" && (cd <repo-dir> && npm start)`);
}

function appEnv(): void {
  const state = readState();
  out(`export LEDGERLY_LOG_DRAIN_URL='${state.drainUrl}' LEDGERLY_LOG_DRAIN_SECRET='${state.drainSecret}'`);
}

interface Answer {
  status: number;
  by: "application" | "firewall" | "unreachable";
}

async function hit(host: string, method: string, path: string, userAgent: string, body?: string, token?: string): Promise<Answer> {
  try {
    const res = await fetch(`${originOf(host)}${path}`, { method, redirect: "manual", headers: { "user-agent": userAgent, ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) }, ...(body ? { body } : {}), signal: AbortSignal.timeout(10_000) });
    await res.arrayBuffer();
    // The application answers JSON or its own HTML; a block page is Cloudflare's, marked with cf-mitigated.
    return { status: res.status, by: res.headers.get("cf-mitigated") ? "firewall" : "application" };
  } catch {
    return { status: 0, by: "unreachable" };
  }
}

function rateOf(value: string | undefined, fallback: number): number {
  const rate = Number(value ?? fallback);
  return Number.isFinite(rate) && rate > 0 ? Math.min(rate, MAX_RATE) : fallback;
}

async function traffic(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { rate: { type: "string" }, quiet: { type: "boolean", default: false } } });
  const state = readState();
  const rate = rateOf(values.rate, 8);
  const pages: [string, string][] = [["GET", "/"], ["GET", "/healthz"], ["GET", "/invoices"], ["GET", "/invoices/preview"], ["GET", "/me"], ["GET", "/"], ["GET", "/invoices/inv_acme_001"], ["GET", "/healthz"]];
  let sent = 0;
  let running = true;
  process.on("SIGINT", () => {
    running = false;
  });
  out(`ordinary browsing against ${originOf(state.host)} at ${rate}/s (Ctrl-C to stop)`);
  while (running) {
    const [method, path] = pages[sent % pages.length] ?? ["GET", "/"];
    void hit(state.host, method, path, BROWSERS[sent % BROWSERS.length] ?? "", undefined).then((a) => {
      if (!values.quiet || a.by !== "application") out(`${clock()}  ${String(a.status).padEnd(3)} ${method.padEnd(4)} ${path.padEnd(26)} browser  ${a.by}`);
    });
    sent++;
    await sleep(1000 / rate);
  }
  out(`sent ${sent} requests`);
}

async function attack(args: string[]): Promise<void> {
  const { values } = parseArgs({ args, options: { rate: { type: "string" }, seconds: { type: "string", default: "60" } } });
  const state = readState();
  const rate = rateOf(values.rate, 12);
  const seconds = Math.min(Number(values.seconds) || 60, MAX_ATTACK_SECONDS);
  const windowMs = state.windowSeconds * 1000;
  // A burst that starts with its detector window is judged whole when that window closes.
  await sleep(windowMs - (Date.now() % windowMs) + 200);
  out(`${clock()}  scanner "${SCANNER_USER_AGENT}" against ${originOf(state.host)} at ${rate}/s for up to ${seconds}s`);
  const deadline = Date.now() + seconds * 1000;
  const tally = { application: 0, firewall: 0, unreachable: 0 };
  let sent = 0;
  let running = true;
  process.on("SIGINT", () => {
    running = false;
  });
  while (running && Date.now() < deadline) {
    const path = SCANNER_PATHS[sent % SCANNER_PATHS.length] ?? "/.env";
    void hit(state.host, "GET", path, SCANNER_USER_AGENT).then((a) => {
      tally[a.by]++;
      out(`${clock()}  ${String(a.status).padEnd(3)} GET  ${path.padEnd(26)} scanner  ${a.by === "firewall" ? "BLOCKED AT THE FIREWALL" : a.by === "application" ? "reached the application" : "no answer"}`);
    });
    sent++;
    await sleep(1000 / rate);
  }
  await sleep(1500);
  out(`scanner: ${tally.application} reached the application, ${tally.firewall} blocked at the firewall, ${tally.unreachable} unanswered`);
}

async function exposure(): Promise<void> {
  const state = readState();
  const started = Date.now();
  const result = must("repository sync", await api(state.controlPlaneUrl)("POST", `/v1/applications/${state.applicationId}/repository/sync`));
  out(`${JSON.stringify(result)}\n(${Date.now() - started} ms)`);
  const probe = await hit(state.host, "PUT", "/settings", BROWSERS[0] ?? "", "{}");
  out(`PUT ${originOf(state.host)}/settings -> ${probe.status} ${probe.by === "firewall" ? "BLOCKED AT THE FIREWALL" : probe.by}`);
}

async function status(): Promise<void> {
  const state = readState();
  const call = api(state.controlPlaneUrl);
  const drains = must("drains", await call("GET", `/v1/integrations/origin/log-drains?applicationId=${state.applicationId}`));
  for (const d of list(drains, "items")) out(`drain ${text(d, "id")}: baseline ${JSON.stringify(field(d, "baseline"))} counters ${JSON.stringify(field(d, "counters"))}`);
  const proposals = must("proposals", await call("GET", `/v1/integrations/vercel/log-drains/proposals?applicationId=${state.applicationId}`));
  for (const p of list(proposals, "items")) out(`proposal ${text(p, "kind")}:${text(p, "value")} policy ${text(p, "policy", "id")} ${text(p, "policy", "status")} external ${JSON.stringify(field(p, "external"))}`);
  const quarantines = must("quarantines", await call("GET", `/v1/quarantines?applicationId=${state.applicationId}`));
  for (const q of list(quarantines, "items")) out(`quarantine ${text(q, "id")} ${text(q, "state")} scope ${JSON.stringify(field(q, "scope"))} external ${JSON.stringify(field(q, "external"))}`);
}

async function reset(): Promise<void> {
  const state = readState();
  const call = api(state.controlPlaneUrl);
  const policies = must("policies", await call("GET", `/v1/policies?applicationId=${state.applicationId}&limit=200`));
  for (const p of list(policies, "items")) {
    const id = text(p, "id");
    const current = text(p, "status");
    if (current === "REVOKED" || current === "SUPERSEDED") continue;
    const revoked = await call("POST", `/v1/policies/${id}/revoke`, { reason: "demo reset" });
    out(`policy ${id} (${current}) -> ${revoked.ok ? "revoked" : `not revoked: ${revoked.error.status} ${JSON.stringify(revoked.error.body)}`}`);
  }
  const removed = await call("DELETE", `/v1/integrations/origin/log-drains/${state.drainId}`);
  out(`drain ${state.drainId} -> ${removed.ok ? "deleted" : `not deleted: ${removed.error.status}`}`);
  out('firewall rules are removed by the revocations above; check with "status" in the provider dashboard.\nThe fix pull request and its branch stay on GitHub: close them there (gh pr close <n> --delete-branch).');
}

const [command, ...rest] = process.argv.slice(2);
const commands: Record<string, () => Promise<void> | void> = { setup: () => setup(rest), "app-env": appEnv, traffic: () => traffic(rest), attack: () => attack(rest), exposure, status, reset };
const run = command ? commands[command] : undefined;
if (!run) die(`usage: demo-live.ts <${Object.keys(commands).join("|")}>`);
else await run();
