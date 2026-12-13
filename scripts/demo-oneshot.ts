/**
 * One command for the camera: prove the differentiator end to end against a real external edge.
 * It reads the state that `demo-live.ts setup` wrote (.immune/demo-live.json), checks Cloudflare and Slack
 * are connected, replays a bounded scanner burst against the application's public hostname, then polls the
 * control plane until Fence has proposed a rule and the real firewall is enforcing it — printing a timestamped
 * timeline so the clip narrates itself. It creates nothing itself: every rule is authored by the control
 * plane from the traffic it observes.
 *
 * Needs IMMUNE_USER_TOKEN in the environment (the operator token, same as demo-live.ts).
 *   set -a; . ./.env.generated; set +a
 *   pnpm exec tsx scripts/demo-oneshot.ts
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const STATE_FILE = resolve(root, ".immune/demo-live.json");
const SCANNER_USER_AGENT = "immune-demo-scanner/1.0";
const SCANNER_PATHS = ["/.env", "/.git/config", "/wp-login.php", "/admin", "/.aws/credentials", "/phpmyadmin/", "/xmlrpc.php", "/admin/users", "/.env.production", "/wp-admin/install.php"];
const ATTACK_RATE = 12;
const ATTACK_SECONDS = 25;
const POLL_TIMEOUT_MS = 90_000;
const POLL_EVERY_MS = 2_000;

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const die = (message: string): never => {
  process.stderr.write(`${message}\n`);
  process.exit(1);
};
const clock = (): string => new Date().toISOString().slice(11, 19);
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const field = (v: unknown, ...path: string[]): unknown => path.reduce<unknown>((at, key) => (isRecord(at) ? at[key] : undefined), v);
const str = (v: unknown, ...path: string[]): string | null => {
  const value = field(v, ...path);
  return typeof value === "string" ? value : null;
};
const list = (v: unknown, ...path: string[]): unknown[] => {
  const value = field(v, ...path);
  return Array.isArray(value) ? value : [];
};
const isLocal = (host: string): boolean => /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
const originOf = (host: string): string => `${isLocal(host) ? "http" : "https"}://${host}`;

interface State {
  controlPlaneUrl: string;
  applicationId: string;
  host: string;
  windowSeconds: number;
}

function readState(): State {
  if (!existsSync(STATE_FILE)) return die(`no demo state at ${STATE_FILE}: run "demo-live.ts setup" first`);
  const parsed: unknown = JSON.parse(readFileSync(STATE_FILE, "utf8"));
  const controlPlaneUrl = str(parsed, "controlPlaneUrl");
  const applicationId = str(parsed, "applicationId");
  const host = str(parsed, "host");
  if (controlPlaneUrl === null || applicationId === null || host === null) return die("demo state is incomplete: run setup again");
  return { controlPlaneUrl, applicationId, host, windowSeconds: Number(field(parsed, "windowSeconds")) || 10 };
}

function api(controlPlaneUrl: string) {
  const token = process.env.IMMUNE_USER_TOKEN ?? die("IMMUNE_USER_TOKEN is not set (set -a; . ./.env.generated; set +a)");
  return async (method: string, path: string): Promise<Result<unknown, { status: number; body: unknown }>> => {
    try {
      const res = await fetch(`${controlPlaneUrl}${path}`, { method, headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(30_000) });
      const raw = await res.text();
      let parsed: unknown = null;
      try {
        parsed = raw ? JSON.parse(raw) : null;
      } catch {
        parsed = raw;
      }
      return res.ok ? { ok: true, value: parsed } : { ok: false, error: { status: res.status, body: parsed } };
    } catch (error) {
      return { ok: false, error: { status: 0, body: error instanceof Error ? error.message : String(error) } };
    }
  };
}

async function hitHost(host: string, path: string): Promise<"firewall" | "application" | "unreachable"> {
  try {
    const res = await fetch(`${originOf(host)}${path}`, { method: "GET", redirect: "manual", headers: { "user-agent": SCANNER_USER_AGENT }, signal: AbortSignal.timeout(10_000) });
    const page = await res.text();
    const blocked = res.status === 403 && res.headers.get("server") === "cloudflare" && page.includes("cf-error-details");
    return blocked || res.headers.get("cf-mitigated") ? "firewall" : "application";
  } catch {
    return "unreachable";
  }
}

/** A proposal whose policy is enforcing and whose external state names a deployed firewall rule. */
function enforcedExternalRule(proposals: unknown): { value: string; externalId: string } | null {
  for (const p of list(proposals, "items")) {
    const status = str(p, "policy", "status");
    if (status !== "ENFORCING") continue;
    const external = field(p, "external");
    const externalId = str(external, "ruleId") ?? str(external, "id") ?? (Array.isArray(field(external, "rules")) ? str(field(external, "rules", "0"), "id") : null);
    if (externalId !== null) return { value: str(p, "value") ?? str(p, "kind") ?? "rule", externalId };
  }
  return null;
}

async function main(): Promise<void> {
  const state = readState();
  const call = api(state.controlPlaneUrl);
  out(`# Fence end-to-end — ${originOf(state.host)} via ${state.controlPlaneUrl}`);
  out("");

  if (isLocal(state.host)) out(`${clock()}  WARNING: host is local (${state.host}); rules will exist only in Fence, not in real Cloudflare.`);

  out(`${clock()}  preflight: Cloudflare…`);
  const cfResult = await call("GET", "/v1/integrations/cloudflare/status");
  const cfValue = cfResult.ok ? cfResult.value : die(`Cloudflare not reachable/connected: ${cfResult.error.status} ${JSON.stringify(cfResult.error.body)}`);
  const perms = field(cfValue, "capabilities", "permissions");
  if (perms === undefined) die(`Cloudflare not connected: ${JSON.stringify(cfValue)}`);
  out(`${clock()}  Cloudflare connected (permissions ${JSON.stringify(perms)}).`);

  const slack = await call("GET", "/v1/integrations/slack/status");
  if (slack.ok) {
    if (field(slack.value, "connected") !== false) out(`${clock()}  Slack connected (${str(slack.value, "channel") ?? "channel set"}).`);
    else out(`${clock()}  Slack status: ${JSON.stringify(slack.value)} — messages may go to the local outbox.`);
  } else out(`${clock()}  Slack status: ${slack.error.status} — messages may go to the local outbox.`);

  out("");
  out(`${clock()}  attack: scanner "${SCANNER_USER_AGENT}" at ${ATTACK_RATE}/s for ${ATTACK_SECONDS}s`);
  const windowMs = state.windowSeconds * 1000;
  await sleep(windowMs - (Date.now() % windowMs) + 200);
  const deadline = Date.now() + ATTACK_SECONDS * 1000;
  const tally = { application: 0, firewall: 0, unreachable: 0 };
  let sent = 0;
  while (Date.now() < deadline) {
    const path = SCANNER_PATHS[sent % SCANNER_PATHS.length] ?? "/.env";
    void hitHost(state.host, path).then((by) => {
      tally[by]++;
      if (by === "firewall") out(`${clock()}  ${path} → BLOCKED AT THE FIREWALL`);
    });
    sent++;
    await sleep(1000 / ATTACK_RATE);
  }
  await sleep(1500);
  out(`${clock()}  scanner sent ${sent}: ${tally.application} reached the app, ${tally.firewall} blocked at the firewall.`);

  out("");
  out(`${clock()}  waiting for Fence to propose and the firewall to enforce…`);
  const until = Date.now() + POLL_TIMEOUT_MS;
  while (Date.now() < until) {
    const proposals = await call("GET", `/v1/integrations/vercel/log-drains/proposals?applicationId=${state.applicationId}`);
    if (proposals.ok) {
      const enforced = enforcedExternalRule(proposals.value);
      if (enforced !== null) {
        out(`${clock()}  RULE LIVE IN CLOUDFLARE — Fence authored a rule for "${enforced.value}", external id ${enforced.externalId}.`);
        out(`${clock()}  (Slack received the "Applied" message if connected.)`);
        const probe = await hitHost(state.host, "/.env");
        out(`${clock()}  re-probe /.env → ${probe === "firewall" ? "BLOCKED AT THE FIREWALL" : probe}`);
        out("");
        out("Done. Cloudflare let the battery through; Fence found the gap and authored the rule.");
        return;
      }
    }
    await sleep(POLL_EVERY_MS);
  }
  die("timed out waiting for the enforced rule. Check: drain shipping logs, authority grants automatic, a free Cloudflare rule slot.");
}

void main();
