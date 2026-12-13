import {
  DEFAULT_DETECTOR_CONFIG,
  closeWindow,
  createDetectorState,
  ingestEntries,
} from "@immune/log-drain/detector";
import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import { pullDatadogLogs } from "../src/datadog";
import { LAB_SYNTHETIC_TAG, labSeedDatadogLogs } from "../src/datadog-intake";

const WINDOW_MS = DEFAULT_DETECTOR_CONFIG.windowMs;
const BASELINE_WINDOWS = DEFAULT_DETECTOR_CONFIG.minBaselineWindows + 1;
const NORMAL_PER_WINDOW = 90;
const SPIKE_REQUESTS = 130;
const RUN_TAG_KEY = "immune_seed_run";
const RUN_ID = /^[a-z0-9]{4,32}$/;

const BROWSERS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
];
const SCANNER = "sqlmap/1.8.2#stable (https://sqlmap.org)";
const SCANNER_PATHS = ["/.env", "/wp-login.php", "/.git/config", "/admin/config.php"];

const out = (line: string): void => {
  process.stdout.write(`${line}\n`);
};

function option(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index === -1 ? undefined : process.argv[index + 1];
}

function numericOption(name: string, fallback: number): number {
  const raw = option(name);
  if (raw === undefined) return fallback;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value > 0 ? value : fallback;
}

/**
 * Normal traffic comes from the documentation ranges 192.0.2.0/24 and 203.0.113.0/24, the spike from
 * 198.51.100.0/24: none of them is routable, so no rule proposed from this data can touch a real client.
 */
function syntheticTraffic(now: number): NormalizedLogEntry[] {
  const lastWindow = Math.floor(now / WINDOW_MS) * WINDOW_MS - WINDOW_MS;
  const firstWindow = lastWindow - BASELINE_WINDOWS * WINDOW_MS;
  const entries: NormalizedLogEntry[] = [];
  for (let w = 0; w <= BASELINE_WINDOWS; w++) {
    const start = firstWindow + w * WINDOW_MS;
    for (let i = 0; i < NORMAL_PER_WINDOW; i++) {
      entries.push({
        timestamp: start + Math.floor((i * WINDOW_MS) / NORMAL_PER_WINDOW),
        ip: `${i % 2 === 0 ? "192.0.2" : "203.0.113"}.${(i % 120) + 1}`,
        userAgent: BROWSERS[i % BROWSERS.length],
        method: i % 9 === 0 ? "POST" : "GET",
        path: i % 9 === 0 ? "/api/cart" : `/productos/${i % 7}`,
        status: i % 45 === 0 ? 404 : 200,
      });
    }
  }
  for (let i = 0; i < SPIKE_REQUESTS; i++) {
    entries.push({
      timestamp: lastWindow + Math.floor((i * WINDOW_MS) / SPIKE_REQUESTS),
      ip: `198.51.100.${(i % 50) + 1}`,
      userAgent: SCANNER,
      method: "GET",
      path: SCANNER_PATHS[i % SCANNER_PATHS.length] ?? "/.env",
      status: i % 5 === 0 ? 403 : 404,
    });
  }
  return entries;
}

function requireEnv(name: string): string | undefined {
  const value = process.env[name];
  if (value === undefined || value.length === 0) {
    out(`missing environment variable ${name}`);
    return undefined;
  }
  return value;
}

async function seed(site: string): Promise<number> {
  const apiKey = requireEnv("DD_API_KEY");
  if (apiKey === undefined) return 2;
  const runId = option("run") ?? Date.now().toString(36);
  if (!RUN_ID.test(runId)) {
    out("--run must be 4 to 32 characters of [a-z0-9]");
    return 2;
  }
  const entries = syntheticTraffic(Date.now());
  const result = await labSeedDatadogLogs({ site, apiKey }, entries, {
    service: "immune-lab",
    ddsource: "immune-lab",
    ddtags: [`${RUN_TAG_KEY}:${runId}`],
  });
  if (!result.ok) {
    out(`seed failed after ${result.error.sent} logs: ${JSON.stringify(result.error.error)}`);
    return 1;
  }
  out(`seeded ${result.value.sent} synthetic logs in ${result.value.batches} batches on ${site}`);
  out(`tags: ${result.value.tags.join(", ")}`);
  out(`skipped: ${JSON.stringify(result.value.skipped)}`);
  out(`next: pnpm datadog:pull --run ${runId} --expect ${result.value.sent}`);
  return 0;
}

async function pull(site: string): Promise<number> {
  const apiKey = requireEnv("DD_API_KEY");
  const applicationKey = requireEnv("DD_APP_KEY");
  if (apiKey === undefined || applicationKey === undefined) return 2;
  const runId = option("run");
  if (runId === undefined || !RUN_ID.test(runId)) {
    out("pull needs --run <id> as printed by seed");
    return 2;
  }
  const expected = numericOption("expect", 1);
  const attempts = numericOption("attempts", 8);
  const waitMs = numericOption("wait-ms", 15_000);
  const query = `${LAB_SYNTHETIC_TAG} ${RUN_TAG_KEY}:${runId}`;

  for (let attempt = 1; attempt <= attempts; attempt++) {
    const now = Date.now();
    const pulled = await pullDatadogLogs(
      { site, apiKey, applicationKey },
      { query, from: now - 3 * 60 * 60 * 1000, to: now },
    );
    if (!pulled.ok) {
      out(`search failed: ${JSON.stringify(pulled.error)}`);
      return 1;
    }
    const report = pulled.value;
    out(
      `attempt ${attempt}/${attempts}: ${report.received} events in ${report.pages} pages, ${report.entries.length} normalized`,
    );
    // Indexing lags behind intake, so a short count right after seeding is expected.
    if (report.received < expected && attempt < attempts) {
      await new Promise((resolve) => setTimeout(resolve, waitMs));
      continue;
    }
    out(`skipped: ${JSON.stringify(report.skipped)}`);
    if (report.truncated !== null) out(`truncated by ${report.truncated}`);
    for (const warning of report.warnings) out(`warning: ${warning}`);
    if (report.received < expected)
      out(`only ${report.received} of ${expected} expected events were indexed`);

    const state = createDetectorState();
    const findings = [...ingestEntries(state, report.entries), ...closeWindow(state)];
    out(`detector: ${state.windowsLearned} windows, ${findings.length} findings`);
    for (const finding of findings) {
      out(`- [${finding.rule}] ${finding.kind} ${finding.key} -> ${finding.proposal.suggestedAction}`);
      out(`  ${finding.proposal.rationale}`);
    }
    return findings.length > 0 ? 0 : 1;
  }
  return 1;
}

const command = process.argv[2];
const site = process.env.DD_SITE ?? "datadoghq.com";
if (command === "seed") process.exitCode = await seed(site);
else if (command === "pull") process.exitCode = await pull(site);
else {
  out("usage: tsx scripts/datadog-live.ts seed [--run <id>]");
  out("       tsx scripts/datadog-live.ts pull --run <id> [--expect <n>] [--attempts <n>] [--wait-ms <n>]");
  process.exitCode = 2;
}
