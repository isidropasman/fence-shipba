/**
 * Traffic for the three-panel firewall demo. Builds batches in the Vercel Log Drain format
 * (packages/log-drain/src/vercel.ts), signs them with the drain secret and posts them to the control
 * plane's ingest endpoint.
 *
 *   setup     create a drain through the API and print `export` lines for the variables below
 *   baseline  SYNTHETIC ordinary traffic in past windows, to warm the detector's baseline quickly
 *   attack    SYNTHETIC burst from another range with a scanner user agent on sensitive paths
 *   live      REAL requests to a deployment you own; each real response is mirrored as a log drain entry
 *
 * `baseline` and `attack` generate everything they send: every line they print is tagged [synthetic].
 * `live` is a local mirror of the log drain: Vercel's Hobby plan has no log drains, so this posts what the
 * real drain would deliver for the requests it makes itself. On a Pro plan the real drain replaces it,
 * pointed at the same ingest URL.
 *
 * Reads IMMUNE_DEMO_DRAIN_URL, IMMUNE_DEMO_DRAIN_SECRET and IMMUNE_DEMO_DRAIN_WINDOW_SECONDS (baseline,
 * attack, live); IMMUNE_CONTROL_PLANE_URL, IMMUNE_USER_TOKEN and IMMUNE_APP_ID (setup); DEMO_ALLOWED_HOST
 * (live, one extra host besides *.vercel.app). See docs/getting-started/demo-firewall.md.
 */
import { createHmac } from "node:crypto";
import { parseArgs } from "node:util";

type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };

/** The detector's default window; a demo drain can be registered with a shorter one (`setup --window-seconds`). */
const DEFAULT_WINDOW_SECONDS = 300;
const SYNTHETIC_HOST = "synthetic-demo.example";

/**
 * Private and documentation ranges on purpose: a rule proposed from this demo can never name address
 * space that belongs to someone. The country labels only exist in scripts/demo-geo-ranges.synthetic.json.
 */
const SYNTHETIC_NORMAL_ORIGINS = [
  { label: "AR", prefix: "10.20", networks: 30, weight: 97 },
  { label: "UY", prefix: "10.30", networks: 2, weight: 3 },
] as const;
const SYNTHETIC_ATTACK_ORIGIN = { label: "CN", prefix: "198.51.100" } as const;

const SYNTHETIC_BROWSER_USER_AGENTS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
] as const;
const SYNTHETIC_SCANNER_USER_AGENT = "sqlmap/1.8.4#stable (synthetic demo traffic)";
const SYNTHETIC_NORMAL_PATHS = ["/", "/productos", "/productos/1", "/productos/2", "/productos/3", "/carrito", "/checkout", "/api/catalogo", "/contacto", "/login"] as const;
const SYNTHETIC_SENSITIVE_PATHS = ["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/index.php", "/admin/config.php"] as const;

interface SyntheticHit {
  timestamp: number;
  ip: string;
  label: string;
  method: string;
  path: string;
  status: number;
  userAgent: string;
}

/** Seeded so two runs with the same arguments produce the same traffic. */
function createRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(random: () => number, items: readonly T[]): T {
  const item = items[Math.floor(random() * items.length)];
  if (item === undefined) throw new Error("pick from an empty list");
  return item;
}

function syntheticNormalHit(random: () => number, from: number, to: number): SyntheticHit {
  const origin = random() * 100 < SYNTHETIC_NORMAL_ORIGINS[0].weight ? SYNTHETIC_NORMAL_ORIGINS[0] : SYNTHETIC_NORMAL_ORIGINS[1];
  const path = pick(random, SYNTHETIC_NORMAL_PATHS);
  return {
    timestamp: Math.floor(from + random() * (to - from)),
    ip: `${origin.prefix}.${Math.floor(random() * origin.networks)}.${1 + Math.floor(random() * 250)}`,
    label: origin.label,
    method: path === "/checkout" && random() < 0.5 ? "POST" : "GET",
    path,
    status: random() < 0.02 ? 404 : 200,
    userAgent: pick(random, SYNTHETIC_BROWSER_USER_AGENTS),
  };
}

function syntheticAttackHit(random: () => number, from: number, to: number): SyntheticHit {
  return {
    timestamp: Math.floor(from + random() * (to - from)),
    ip: `${SYNTHETIC_ATTACK_ORIGIN.prefix}.${1 + Math.floor(random() * 250)}`,
    label: SYNTHETIC_ATTACK_ORIGIN.label,
    method: "GET",
    path: pick(random, SYNTHETIC_SENSITIVE_PATHS),
    status: random() < 0.9 ? 404 : 403,
    userAgent: SYNTHETIC_SCANNER_USER_AGENT,
  };
}

let syntheticRequestSeq = 0;

function toVercelRecord(hit: SyntheticHit, runId: string): Record<string, unknown> {
  const requestId = `synthetic-${runId}-${++syntheticRequestSeq}`;
  return {
    id: requestId,
    deploymentId: "dpl_synthetic_demo",
    projectName: "synthetic-demo",
    source: "synthetic-demo",
    host: SYNTHETIC_HOST,
    timestamp: hit.timestamp,
    path: hit.path,
    statusCode: hit.status,
    requestId,
    proxy: {
      timestamp: hit.timestamp,
      method: hit.method,
      host: SYNTHETIC_HOST,
      path: hit.path,
      userAgent: [hit.userAgent],
      referer: "",
      statusCode: hit.status,
      clientIp: hit.ip,
      region: "gru1",
      scheme: "https",
      vercelId: requestId,
    },
  };
}

function shortUserAgent(userAgent: string): string {
  if (userAgent.startsWith("sqlmap")) return "sqlmap";
  if (userAgent.includes("Firefox/")) return "firefox";
  if (userAgent.includes("Chrome/")) return "chrome";
  return "safari";
}

function formatLine(hit: SyntheticHit): string {
  const time = new Date(hit.timestamp).toISOString().slice(0, 19);
  return `[synthetic] ${time}Z  ${hit.ip.padEnd(15)}  ${hit.label}  ${hit.method.padEnd(4)} ${hit.path.padEnd(22)} ${hit.status}  ${shortUserAgent(hit.userAgent)}`;
}

const out = (text: string): void => {
  process.stdout.write(`${text}\n`);
};
const note = (text: string): void => {
  process.stderr.write(`${text}\n`);
};
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

interface DrainTarget {
  url: string;
  secret: string;
}

async function postBatch(target: DrainTarget, records: readonly Record<string, unknown>[]): Promise<Result<Record<string, unknown>, string>> {
  const body = records.map((record) => JSON.stringify(record)).join("\n");
  const signature = createHmac("sha1", target.secret).update(body).digest("hex");
  let response: Response;
  let text: string;
  try {
    response = await fetch(target.url, { method: "POST", headers: { "content-type": "application/x-ndjson", "x-vercel-signature": signature }, body });
    text = await response.text();
  } catch (cause) {
    return { ok: false, error: `ingest endpoint unreachable: ${cause instanceof Error ? cause.message : "network error"}` };
  }
  if (response.status !== 202) return { ok: false, error: `ingest answered ${response.status}: ${text.slice(0, 300)}` };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, error: "ingest answered 202 without a JSON body" };
  }
  return typeof parsed === "object" && parsed !== null ? { ok: true, value: parsed as Record<string, unknown> } : { ok: false, error: "ingest answered 202 with an unexpected body" };
}

interface SendOptions {
  runId: string;
  quiet: boolean;
  delayMs: number;
  windowMs: number;
}

async function sendAndReport(target: DrainTarget, label: string, hits: SyntheticHit[], options: SendOptions): Promise<Result<Record<string, unknown>, string>> {
  hits.sort((a, b) => a.timestamp - b.timestamp);
  if (!options.quiet) {
    for (const hit of hits) {
      out(formatLine(hit));
      if (options.delayMs > 0) await sleep(options.delayMs);
    }
  }
  const sent = await postBatch(target, hits.map((hit) => toVercelRecord(hit, options.runId)));
  if (!sent.ok) return sent;
  out(`[synthetic] -- ${label}: sent ${hits.length}, control plane accepted ${String(sent.value.accepted)}, skipped ${String(sent.value.skipped)}, findings ${String(sent.value.findings)}`);
  reportProposals("[synthetic]", sent.value);
  return sent;
}

/** Returns how many proposals the ingest answer carried. */
function reportProposals(tag: string, summary: Record<string, unknown>): number {
  const proposals = Array.isArray(summary.proposals) ? summary.proposals : [];
  for (const proposal of proposals) {
    if (typeof proposal !== "object" || proposal === null) continue;
    const p = proposal as Record<string, unknown>;
    out(`${tag} -- control plane ${p.deduplicated === true ? "updated proposal for" : "proposed a rule for"} ${String(p.kind)} ${String(p.value)} (policy ${String(p.policyId)}, seen in ${String(p.occurrences)} window(s))`);
  }
  return proposals.length;
}

const windowStartOf = (timestamp: number, windowMs: number): number => Math.floor(timestamp / windowMs) * windowMs;

async function runBaseline(target: DrainTarget, windows: number, requests: number, random: () => number, options: SendOptions): Promise<Result<true, string>> {
  const { windowMs } = options;
  // Ends two windows back, so `attack` can use the last complete window and still be newer than this.
  const last = windowStartOf(Date.now(), windowMs) - 2 * windowMs;
  out(`[synthetic] baseline: ${windows} windows of ${requests} generated requests, timestamps in the past, from ${new Date(last - (windows - 1) * windowMs).toISOString()} to ${new Date(last + windowMs).toISOString()}`);
  for (let i = windows - 1; i >= 0; i--) {
    const start = last - i * windowMs;
    const hits = Array.from({ length: requests }, () => syntheticNormalHit(random, start, start + windowMs));
    const sent = await sendAndReport(target, `baseline window ${windows - i}/${windows}`, hits, options);
    if (!sent.ok) return sent;
  }
  return { ok: true, value: true };
}

async function runAttack(target: DrainTarget, requests: number, normalRequests: number, random: () => number, options: SendOptions): Promise<Result<true, string>> {
  const { windowMs } = options;
  const now = Date.now();
  const current = windowStartOf(now, windowMs);
  const start = current - windowMs;
  out(`[synthetic] attack: ${requests} generated scanner requests from ${SYNTHETIC_ATTACK_ORIGIN.prefix}.0/24 mixed with ${normalRequests} ordinary ones, window ${new Date(start).toISOString()} to ${new Date(current).toISOString()}`);
  const hits = [
    ...Array.from({ length: normalRequests }, () => syntheticNormalHit(random, start, current)),
    ...Array.from({ length: requests }, () => syntheticAttackHit(random, start, current)),
  ];
  const sent = await sendAndReport(target, "attack window", hits, options);
  if (!sent.ok) return sent;
  // The detector evaluates a window when the first entry of a later one arrives.
  const trailing = Array.from({ length: 20 }, () => syntheticNormalHit(random, current, Math.max(current + 1, now)));
  const closed = await sendAndReport(target, "ordinary traffic after the burst", trailing, options);
  if (!closed.ok) return closed;
  if (closed.value.findings === 0) out("[synthetic] -- no finding: the baseline is not warm yet (run `baseline` first), or this window already had traffic and will be evaluated when it closes");
  return { ok: true, value: true };
}

async function runSetup(windowSeconds: number | null, onlyUserAgent: boolean): Promise<Result<true, string>> {
  const base = (process.env.IMMUNE_CONTROL_PLANE_URL ?? "http://localhost:4100").replace(/\/+$/, "");
  const token = process.env.IMMUNE_USER_TOKEN;
  const applicationId = process.env.IMMUNE_APP_ID;
  if (!token || !applicationId) return { ok: false, error: "IMMUNE_USER_TOKEN and IMMUNE_APP_ID are required (source .env.generated)" };
  const detector = { ...(windowSeconds === null ? {} : { windowSeconds }), ...(onlyUserAgent ? { proposeKinds: ["user-agent"] } : {}) };
  let response: Response;
  let body: unknown;
  try {
    response = await fetch(`${base}/v1/integrations/vercel/log-drains`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify({ applicationId, label: "firewall demo drain", detector }) });
    body = await response.json();
  } catch (cause) {
    return { ok: false, error: `control plane unreachable at ${base}: ${cause instanceof Error ? cause.message : "network error"}` };
  }
  if (response.status !== 201 || typeof body !== "object" || body === null) return { ok: false, error: `drain creation answered ${response.status}: ${JSON.stringify(body).slice(0, 300)}` };
  const created = body as Record<string, unknown>;
  if (typeof created.ingestUrl !== "string" || typeof created.secret !== "string") return { ok: false, error: "drain creation answered without ingestUrl and secret" };
  // The ingest URL the control plane advertises is its public one; the demo posts to the instance it just talked to.
  const url = `${base}${new URL(created.ingestUrl).pathname}`;
  note(`created drain for application ${applicationId} (window ${windowSeconds ?? DEFAULT_WINDOW_SECONDS}s, proposes ${onlyUserAgent ? "user-agent rules only" : "every origin kind"}); the secret is shown only here`);
  out(`export IMMUNE_DEMO_DRAIN_URL='${url}'`);
  out(`export IMMUNE_DEMO_DRAIN_SECRET='${created.secret}'`);
  out(`export IMMUNE_DEMO_DRAIN_WINDOW_SECONDS='${windowSeconds ?? DEFAULT_WINDOW_SECONDS}'`);
  return { ok: true, value: true };
}

const LIVE_MAX_REQUESTS = 300;
const LIVE_MAX_RATE = 5;
const LIVE_CLOSING_REQUESTS = 5;
const LIVE_REQUEST_TIMEOUT_MS = 10_000;
/**
 * TEST-NET-1 (RFC 5737). The mirror runs on the client side and cannot see the address Vercel would log,
 * and it does not ask a third party for it. A placeholder that belongs to nobody also means a network
 * rule proposed from mirrored traffic could never block the operator.
 */
const LIVE_PLACEHOLDER_CLIENT_IP = "192.0.2.1";
/** Not a real tool's name on purpose: a 403 for it can only come from the rule this demo deploys, not from the platform's own bot rules. */
const LIVE_SCANNER_USER_AGENT = "immune-demo-scanner/1.0 (firewall demo; inert)";
/** Endpoints of examples/vercel-edge-target that answer 200 to a plain GET. */
const LIVE_BROWSE_PATHS = ["/api/health", "/api/products", "/api/invoices", "/api/invoices/inv_1001", "/api/invoices/inv_1003"] as const;
const LIVE_ATTACK_PATHS = ["/.env", "/.git/config", "/wp-login.php", "/api/admin/users", "/wp-admin/install.php", "/phpmyadmin/index.php", "/.aws/credentials", "/admin/config.php", "/backup.sql", "/.env.production"] as const;

function allowedLiveTarget(raw: string): Result<URL, string> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: `--target is not a URL: ${raw}` };
  }
  if (url.username || url.password) return { ok: false, error: "--target must not carry credentials" };
  const extra = process.env.DEMO_ALLOWED_HOST?.trim().toLowerCase();
  if (url.protocol === "https:" && url.hostname.endsWith(".vercel.app")) return { ok: true, value: url };
  if (extra && url.hostname === extra && (url.protocol === "https:" || url.protocol === "http:")) return { ok: true, value: url };
  return { ok: false, error: `live only sends requests to https://*.vercel.app or to the host in DEMO_ALLOWED_HOST; ${url.hostname} is neither` };
}

interface LiveOptions {
  target: URL;
  browse: number;
  attack: number;
  rate: number;
  clientIp: string;
  scannerUserAgent: string;
  windowMs: number;
  runId: string;
}

interface LiveCounts {
  sent: number;
  reachedApp: number;
  stoppedBefore: number;
  proposals: number;
}

async function runLive(drain: DrainTarget, options: LiveOptions): Promise<Result<true, string>> {
  const { target, windowMs } = options;
  const intervalMs = Math.ceil(1000 / options.rate);
  const counts: Record<"browser" | "scanner", LiveCounts> = { browser: { sent: 0, reachedApp: 0, stoppedBefore: 0, proposals: 0 }, scanner: { sent: 0, reachedApp: 0, stoppedBefore: 0, proposals: 0 } };
  let seq = 0;
  let nextSlot = 0;

  const request = async (who: "browser" | "scanner", path: string): Promise<Result<true, string>> => {
    const wait = nextSlot - Date.now();
    if (wait > 0) await sleep(wait);
    nextSlot = Date.now() + intervalMs;
    const userAgent = who === "scanner" ? options.scannerUserAgent : (SYNTHETIC_BROWSER_USER_AGENTS[seq % SYNTHETIC_BROWSER_USER_AGENTS.length] ?? SYNTHETIC_BROWSER_USER_AGENTS[0]);
    const timestamp = Date.now();
    let status: number;
    let reached: boolean;
    try {
      const response = await fetch(new URL(path, target), { headers: { "user-agent": userAgent }, redirect: "manual", signal: AbortSignal.timeout(LIVE_REQUEST_TIMEOUT_MS) });
      await response.arrayBuffer();
      status = response.status;
      reached = response.headers.get("x-reached-app") === "1";
    } catch (cause) {
      return { ok: false, error: `GET ${path} on ${target.host} failed: ${cause instanceof Error ? cause.message : "network error"}` };
    }
    counts[who].sent++;
    if (reached) counts[who].reachedApp++;
    else counts[who].stoppedBefore++;
    out(`[live] ${new Date(timestamp).toISOString().slice(11, 19)}Z  ${who.padEnd(7)}  GET ${path.padEnd(24)} ${status}  ${reached ? "reached the app (x-reached-app: 1)" : "answered before the app (no x-reached-app)"}`);

    const requestId = `mirror-${options.runId}-${++seq}`;
    const mirrored = await postBatch(drain, [
      { id: requestId, source: "local-mirror", host: target.host, timestamp, path, statusCode: status, requestId, proxy: { timestamp, method: "GET", host: target.host, path, userAgent: [userAgent], statusCode: status, clientIp: options.clientIp, scheme: target.protocol.replace(":", ""), vercelId: requestId } },
    ]);
    if (!mirrored.ok) return mirrored;
    counts[who].proposals += reportProposals("[live]", mirrored.value);
    return { ok: true, value: true };
  };

  out(`[live] real requests to ${target.origin}: ${options.browse} browser + ${options.attack} scanner + ${Math.floor(options.attack / 6) + LIVE_CLOSING_REQUESTS} browser alongside and after the burst, at most ${options.rate} per second`);
  out("[live] local mirror of the log drain: each real response is posted to the ingest endpoint as the entry Vercel's drain would deliver. With a Pro plan the real drain replaces this, pointed at the same ingest URL.");
  out(`[live] client address in the mirrored entries: ${options.clientIp}${options.clientIp === LIVE_PLACEHOLDER_CLIENT_IP ? " (placeholder, TEST-NET-1: the mirror cannot see the address Vercel would log)" : " (from --client-ip)"}; no country data is sent`);

  out("[live] phase 1: ordinary navigation with browser user agents");
  for (let i = 0; i < options.browse; i++) {
    const sent = await request("browser", LIVE_BROWSE_PATHS[i % LIVE_BROWSE_PATHS.length] ?? "/api/health");
    if (!sent.ok) return sent;
  }

  // The detector judges one window at a time: a burst split across two could stay under its thresholds in both.
  const burstMs = (options.attack + Math.floor(options.attack / 6)) * intervalMs;
  if (burstMs < windowMs) {
    const boundary = windowStartOf(Date.now(), windowMs) + windowMs;
    if (boundary - Date.now() < burstMs + 1000) {
      out(`[live] waiting ${Math.ceil((boundary - Date.now()) / 1000)}s for the next ${windowMs / 1000}s detector window, so the burst falls inside one`);
      await sleep(boundary - Date.now() + 250);
    }
  } else {
    out(`[live] the burst takes about ${Math.ceil(burstMs / 1000)}s, longer than the ${windowMs / 1000}s detector window: it will be judged in pieces`);
  }

  out(`[live] phase 2: burst with user agent "${options.scannerUserAgent}" on sensitive and missing paths, ordinary navigation alongside`);
  const burstWindow = windowStartOf(Date.now(), windowMs);
  for (let i = 0; i < options.attack; i++) {
    const sent = await request("scanner", LIVE_ATTACK_PATHS[i % LIVE_ATTACK_PATHS.length] ?? "/.env");
    if (!sent.ok) return sent;
    if (i % 6 === 5) {
      const alongside = await request("browser", LIVE_BROWSE_PATHS[i % LIVE_BROWSE_PATHS.length] ?? "/api/health");
      if (!alongside.ok) return alongside;
    }
  }

  const closesIn = burstWindow + windowMs - Date.now();
  if (closesIn > 0) {
    out(`[live] waiting ${Math.ceil(closesIn / 1000)}s for the detector window to end; it is evaluated when later traffic arrives`);
    await sleep(closesIn + 250);
  }
  out("[live] phase 3: ordinary navigation after the burst");
  for (let i = 0; i < LIVE_CLOSING_REQUESTS; i++) {
    const sent = await request("browser", LIVE_BROWSE_PATHS[i % LIVE_BROWSE_PATHS.length] ?? "/api/health");
    if (!sent.ok) return sent;
  }

  for (const who of ["browser", "scanner"] as const) out(`[live] -- ${who}: ${counts[who].sent} requests, ${counts[who].reachedApp} reached the app, ${counts[who].stoppedBefore} answered before it`);
  if (counts.scanner.stoppedBefore > 0) out(`[live] -- ${counts.scanner.stoppedBefore} of ${counts.scanner.sent} scanner requests were answered before the app: that is what an active firewall rule looks like from the client`);
  else if (counts.browser.proposals + counts.scanner.proposals === 0) out("[live] -- the control plane reported no proposal in this run: the baseline is not warm (run `baseline` first), or the burst was below the detector's thresholds");
  else out("[live] -- approve only the user-agent proposal in the dashboard (/demo/firewall); run `live` again once the rule is active to see the scanner answered before the app");
  return { ok: true, value: true };
}

function positiveInt(value: string | undefined, fallback: number, name: string): Result<number, string> {
  if (value === undefined) return { ok: true, value: fallback };
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? { ok: true, value: n } : { ok: false, error: `--${name} must be a positive integer` };
}

const USAGE =
  "usage: demo-traffic.ts <setup|baseline|attack|live>\n" +
  "  setup     [--window-seconds n] [--only-user-agent]\n" +
  "  baseline  [--windows n] [--requests n] [--seed n] [--delay-ms n] [--quiet]            (synthetic)\n" +
  "  attack    [--requests n] [--normal-requests n] [--seed n] [--delay-ms n] [--quiet]    (synthetic)\n" +
  "  live      --target https://<project>.vercel.app [--browse n] [--attack n] [--rate n] [--client-ip ip] [--scanner-user-agent ua]   (real requests)";

async function main(): Promise<Result<true, string>> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      windows: { type: "string" },
      requests: { type: "string" },
      "normal-requests": { type: "string" },
      seed: { type: "string" },
      "delay-ms": { type: "string" },
      quiet: { type: "boolean", default: false },
      target: { type: "string" },
      "window-seconds": { type: "string" },
      "only-user-agent": { type: "boolean", default: false },
      browse: { type: "string" },
      attack: { type: "string" },
      rate: { type: "string" },
      "client-ip": { type: "string" },
      "scanner-user-agent": { type: "string" },
    },
  });
  const mode = positionals[0];
  if (mode === "setup") {
    const windowSeconds = positiveInt(values["window-seconds"], DEFAULT_WINDOW_SECONDS, "window-seconds");
    if (!windowSeconds.ok) return windowSeconds;
    return runSetup(values["window-seconds"] === undefined ? null : windowSeconds.value, values["only-user-agent"] === true);
  }
  if (mode !== "baseline" && mode !== "attack" && mode !== "live") return { ok: false, error: USAGE };

  const url = process.env.IMMUNE_DEMO_DRAIN_URL;
  const secret = process.env.IMMUNE_DEMO_DRAIN_SECRET;
  if (!url || !secret) return { ok: false, error: 'IMMUNE_DEMO_DRAIN_URL and IMMUNE_DEMO_DRAIN_SECRET are required: eval "$(pnpm exec tsx scripts/demo-traffic.ts setup)"' };
  const windowSeconds = positiveInt(values["window-seconds"] ?? process.env.IMMUNE_DEMO_DRAIN_WINDOW_SECONDS, DEFAULT_WINDOW_SECONDS, "window-seconds");
  if (!windowSeconds.ok) return windowSeconds;
  const windowMs = windowSeconds.value * 1000;

  if (mode === "live") {
    if (!values.target) return { ok: false, error: "live needs --target https://<project>.vercel.app" };
    const target = allowedLiveTarget(values.target);
    const browse = positiveInt(values.browse, 30, "browse");
    const attack = positiveInt(values.attack, 60, "attack");
    const rate = positiveInt(values.rate, 4, "rate");
    if (!target.ok) return target;
    if (!browse.ok) return browse;
    if (!attack.ok) return attack;
    if (!rate.ok) return rate;
    if (rate.value > LIVE_MAX_RATE) return { ok: false, error: `--rate is capped at ${LIVE_MAX_RATE} requests per second` };
    const total = browse.value + attack.value + Math.floor(attack.value / 6) + LIVE_CLOSING_REQUESTS;
    if (total > LIVE_MAX_REQUESTS) return { ok: false, error: `live sends at most ${LIVE_MAX_REQUESTS} requests per run; these arguments add up to ${total}` };
    return runLive({ url, secret }, { target: target.value, browse: browse.value, attack: attack.value, rate: rate.value, clientIp: values["client-ip"] ?? LIVE_PLACEHOLDER_CLIENT_IP, scannerUserAgent: values["scanner-user-agent"] ?? LIVE_SCANNER_USER_AGENT, windowMs, runId: Date.now().toString(36) });
  }

  const seed = positiveInt(values.seed, 1, "seed");
  const delayMs = values["delay-ms"] === undefined ? { ok: true as const, value: mode === "attack" ? 4 : 0 } : positiveInt(values["delay-ms"], 0, "delay-ms");
  const windows = positiveInt(values.windows, 14, "windows");
  const requests = positiveInt(values.requests, mode === "attack" ? 400 : 300, "requests");
  const normalRequests = positiveInt(values["normal-requests"], 300, "normal-requests");
  if (!seed.ok) return seed;
  if (!delayMs.ok) return delayMs;
  if (!windows.ok) return windows;
  if (!requests.ok) return requests;
  if (!normalRequests.ok) return normalRequests;

  // Baseline and attack draw from different streams so re-running one does not change the other.
  const random = createRandom(seed.value * (mode === "attack" ? 7919 : 104729));
  const options: SendOptions = { runId: `${mode}-${Date.now().toString(36)}`, quiet: values.quiet === true, delayMs: delayMs.value, windowMs };
  out("[synthetic] generated demo traffic: these are not real visitors, addresses or attacks");
  return mode === "baseline" ? runBaseline({ url, secret }, windows.value, requests.value, random, options) : runAttack({ url, secret }, requests.value, normalRequests.value, random, options);
}

const result = await main();
if (!result.ok) {
  note(`demo-traffic: ${result.error}`);
  process.exitCode = 1;
}
