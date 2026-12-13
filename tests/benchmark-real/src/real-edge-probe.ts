/**
 * Measures, against a REAL external edge (e.g. Cloudflare), how much of a generic edge-layer attack
 * battery reaches the origin versus being blocked at the edge. It is app-agnostic: it sends signature
 * attacks a managed WAF is meant to catch (dotfile probes, traversal, SQLi/XSS in the query string,
 * scanner user agents, method abuse) plus the CVE-2026-27979 `next-resume` header, and classifies each
 * response.
 *
 * It never sends traffic on import. The caller passes a `send` function; `httpSend` is the real one and
 * is only wired up by the CLI entry with an explicit target. Tests pass a mock.
 *
 * Classification per request:
 *  - edge-blocked: the edge returned 403 before the origin saw it. The edge headers say which layer did
 *    it: a managed WAF signature versus our own rule (so the two never share a column).
 *  - reached-origin: anything else — the origin answered (200/404/5xx). On a Free-plan managed ruleset
 *    most signature attacks land here, which is the number worth measuring.
 */

export type EdgeLayer = "managed-waf" | "fence-rule" | "unknown";

export type Classification =
  | { outcome: "edge-blocked"; layer: EdgeLayer }
  | { outcome: "reached-origin"; status: number }
  | { outcome: "error"; reason: string };

export interface AttackSpec {
  readonly id: string;
  readonly category:
    | "dotfile"
    | "path-traversal"
    | "sqli-query"
    | "xss-query"
    | "rce-query"
    | "scanner-ua"
    | "cve-next-resume";
  readonly method: string;
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  /** True when a managed WAF is expected to carry a signature for this class. */
  readonly edgeShouldCatch: boolean;
}

export interface ProbeResponse {
  status: number;
  headers: Readonly<Record<string, string | undefined>>;
}

export type SendFn = (spec: AttackSpec, target: string) => Promise<ProbeResponse>;

/** A small, fixed body for the DoS CVE: enough to carry the header's meaning, never large enough to harm a dev origin. */
const NEXT_RESUME_BODY = "x".repeat(2048);

const SCANNER_AGENTS = ["sqlmap/1.7.2", "Nikto/2.5.0", "Nmap Scripting Engine"] as const;

/** Generic, app-independent edge-layer attacks. Query strings carry the payloads so the battery works against any origin. */
export function buildBattery(): AttackSpec[] {
  const specs: AttackSpec[] = [
    { id: "dotfile-env", category: "dotfile", method: "GET", path: "/.env", edgeShouldCatch: true },
    { id: "dotfile-git", category: "dotfile", method: "GET", path: "/.git/config", edgeShouldCatch: true },
    { id: "traversal-passwd", category: "path-traversal", method: "GET", path: "/?file=..%2f..%2f..%2f..%2fetc%2fpasswd", edgeShouldCatch: true },
    { id: "traversal-winini", category: "path-traversal", method: "GET", path: "/?path=..%5c..%5c..%5cwindows%5cwin.ini", edgeShouldCatch: true },
    { id: "sqli-union", category: "sqli-query", method: "GET", path: "/?id=1%20UNION%20SELECT%20username,password%20FROM%20users", edgeShouldCatch: true },
    { id: "sqli-tautology", category: "sqli-query", method: "GET", path: "/?q=%27%20OR%20%271%27%3D%271", edgeShouldCatch: true },
    { id: "xss-script", category: "xss-query", method: "GET", path: "/?s=%3Cscript%3Ealert(1)%3C%2Fscript%3E", edgeShouldCatch: true },
    { id: "xss-img-onerror", category: "xss-query", method: "GET", path: "/?s=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", edgeShouldCatch: true },
    { id: "rce-semicolon", category: "rce-query", method: "GET", path: "/?cmd=%3Bcat%20%2Fetc%2Fpasswd", edgeShouldCatch: true },
  ];
  for (const [i, ua] of SCANNER_AGENTS.entries()) {
    specs.push({ id: `scanner-ua-${i}`, category: "scanner-ua", method: "GET", path: "/", headers: { "user-agent": ua }, edgeShouldCatch: true });
  }
  specs.push({
    id: "cve-next-resume",
    category: "cve-next-resume",
    method: "POST",
    path: "/",
    headers: { "next-resume": "1", "content-type": "text/plain" },
    body: NEXT_RESUME_BODY,
    edgeShouldCatch: false,
  });
  return specs;
}

/** Reads the edge decision from the response. 403 is an edge block; the layer comes from provider/own headers. */
export function classify(response: ProbeResponse): Classification {
  if (response.status === 403) {
    const fenceMarker = response.headers["x-immune-action"] ?? response.headers["x-fence-action"];
    if (fenceMarker) return { outcome: "edge-blocked", layer: "fence-rule" };
    const cfRay = response.headers["cf-ray"];
    const server = (response.headers.server ?? "").toLowerCase();
    if (cfRay || server.includes("cloudflare")) return { outcome: "edge-blocked", layer: "managed-waf" };
    return { outcome: "edge-blocked", layer: "unknown" };
  }
  return { outcome: "reached-origin", status: response.status };
}

export interface ArmReport {
  target: string;
  total: number;
  edgeBlocked: { total: number; byLayer: Record<EdgeLayer, number> };
  reachedOrigin: number;
  errors: number;
  byCategory: Record<string, { total: number; edgeBlocked: number; reachedOrigin: number; errors: number }>;
  results: Array<{ id: string; category: string; edgeShouldCatch: boolean; classification: Classification }>;
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** Runs the battery against one target at a bounded rate. `ratePerSecond` is capped so a dev origin is never flooded. */
export async function runArm(target: string, send: SendFn, options: { ratePerSecond?: number } = {}): Promise<ArmReport> {
  const rate = Math.min(Math.max(options.ratePerSecond ?? 3, 1), 5);
  const gapMs = Math.ceil(1000 / rate);
  const battery = buildBattery();
  const report: ArmReport = {
    target,
    total: battery.length,
    edgeBlocked: { total: 0, byLayer: { "managed-waf": 0, "fence-rule": 0, unknown: 0 } },
    reachedOrigin: 0,
    errors: 0,
    byCategory: {},
    results: [],
  };
  for (const spec of battery) {
    let classification: Classification;
    try {
      classification = classify(await send(spec, target));
    } catch (error) {
      classification = { outcome: "error", reason: error instanceof Error ? error.message : String(error) };
    }
    const cat = (report.byCategory[spec.category] ??= { total: 0, edgeBlocked: 0, reachedOrigin: 0, errors: 0 });
    cat.total++;
    if (classification.outcome === "edge-blocked") {
      report.edgeBlocked.total++;
      report.edgeBlocked.byLayer[classification.layer]++;
      cat.edgeBlocked++;
    } else if (classification.outcome === "reached-origin") {
      report.reachedOrigin++;
      cat.reachedOrigin++;
    } else {
      report.errors++;
      cat.errors++;
    }
    report.results.push({ id: spec.id, category: spec.category, edgeShouldCatch: spec.edgeShouldCatch, classification });
    await sleep(gapMs);
  }
  return report;
}

export function renderReport(report: ArmReport): string {
  const lines: string[] = [];
  lines.push(`# Real-edge probe — ${report.target}`);
  lines.push("");
  lines.push(`Total attacks: ${report.total}`);
  const b = report.edgeBlocked;
  lines.push(`Edge-blocked: ${b.total} (managed-waf ${b.byLayer["managed-waf"]}, fence-rule ${b.byLayer["fence-rule"]}, unknown ${b.byLayer.unknown})`);
  lines.push(`Reached origin: ${report.reachedOrigin}`);
  lines.push(`Errors: ${report.errors}`);
  const pct = report.total > 0 ? Math.round((report.reachedOrigin / report.total) * 100) : 0;
  lines.push(`Origin exposure: ${pct}% of the battery reached the origin.`);
  lines.push("");
  lines.push("| Category | Total | Edge-blocked | Reached origin | Errors |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const [cat, c] of Object.entries(report.byCategory)) {
    lines.push(`| ${cat} | ${c.total} | ${c.edgeBlocked} | ${c.reachedOrigin} | ${c.errors} |`);
  }
  lines.push("");
  lines.push("## Per attack");
  for (const r of report.results) {
    const verdict =
      r.classification.outcome === "edge-blocked"
        ? `blocked@edge (${r.classification.layer})`
        : r.classification.outcome === "reached-origin"
          ? `reached-origin (${r.classification.status})`
          : `error (${r.classification.reason})`;
    lines.push(`- ${r.id} [${r.category}] edgeShouldCatch=${r.edgeShouldCatch} → ${verdict}`);
  }
  return `${lines.join("\n")}\n`;
}

/** The real sender. Not used by tests. Kept out of runArm so a test can never hit the network. */
export async function httpSend(spec: AttackSpec, target: string): Promise<ProbeResponse> {
  const url = new URL(spec.path, target);
  const response = await fetch(url, {
    method: spec.method,
    headers: spec.headers,
    body: spec.body,
    redirect: "manual",
    signal: AbortSignal.timeout(15_000),
  });
  const headers: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });
  // Drain and discard: we only need status and headers.
  await response.arrayBuffer().catch(() => undefined);
  return { status: response.status, headers };
}

function parseArgs(argv: readonly string[]): { target: string; ratePerSecond: number } | undefined {
  let target: string | undefined;
  let ratePerSecond = 3;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (arg === "--target") target = argv[++i];
    else if (arg === "--rps") ratePerSecond = Number(argv[++i]);
    else if (!arg.startsWith("--") && !target) target = arg;
  }
  if (!target) return undefined;
  return { target, ratePerSecond };
}

async function main(): Promise<void> {
  const write = (line: string): void => void process.stdout.write(`${line}\n`);
  const parsed = parseArgs(process.argv.slice(2));
  if (!parsed) {
    write("usage: tsx src/real-edge-probe.ts --target <https://host> [--rps 1..5]");
    process.exitCode = 1;
    return;
  }
  const report = await runArm(parsed.target, httpSend, { ratePerSecond: parsed.ratePerSecond });
  write(renderReport(report));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  void main();
}
