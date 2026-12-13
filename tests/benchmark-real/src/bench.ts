import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  DEFAULT_FUNNEL_CONFIG,
  classifyRequest,
  createFunnelState,
  summarizeFunnel,
} from "@immune/traffic-funnel";
import { DEFAULT_LEARNER_CONFIG, compileProfile } from "@immune/traffic-funnel/profile";
import { type ArmRun, runArm } from "./arm";
import { composeDown, composeRecreate, waitForHttp } from "./docker";
import { BENCH_DETECTOR_CONFIG } from "./immune-loop";
import { funnelByLabel } from "./metrics";
import juiceShopProfile from "./profiles/juice-shop";
import { type ArmResult, type BenchResult, renderReport } from "./report";
import type { Result } from "./result";
import type { TrafficProfile } from "./traffic";

const PACKAGE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const COMPOSE_FILE = resolve(PACKAGE_DIR, "docker-compose.yml");
const JUICE_SHOP_IMAGE = "bkimminich/juice-shop:v17.1.1";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const TICK_MS = 250;

interface Options {
  upstream: URL;
  profilePath: string | undefined;
  docker: boolean;
  keepUp: boolean;
  allowRemote: boolean;
  seed: number;
  ratePerSecond: number;
  port: number;
}

function say(line: string): void {
  process.stdout.write(`${line}\n`);
}

function parseOptions(argv: readonly string[]): Result<Options, string> {
  const options: Options = {
    upstream: new URL("http://127.0.0.1:4701"),
    profilePath: undefined,
    docker: true,
    keepUp: false,
    allowRemote: false,
    seed: 20261213,
    ratePerSecond: 120,
    port: 4702,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = (): string | undefined => {
      i += 1;
      return argv[i];
    };
    if (flag === "--no-docker") options.docker = false;
    else if (flag === "--keep-up") options.keepUp = true;
    else if (flag === "--i-own-this-target") options.allowRemote = true;
    else if (flag === "--profile") options.profilePath = value();
    else if (flag === "--upstream") {
      const raw = value();
      if (raw === undefined || !URL.canParse(raw)) return { ok: false, error: "--upstream needs a URL" };
      options.upstream = new URL(raw);
      options.docker = false;
    } else if (flag === "--seed" || flag === "--rate" || flag === "--port") {
      const parsed = Number(value());
      if (!Number.isInteger(parsed) || parsed <= 0)
        return { ok: false, error: `${flag} needs a positive integer` };
      if (flag === "--seed") options.seed = parsed;
      else if (flag === "--rate") options.ratePerSecond = parsed;
      else options.port = parsed;
    } else return { ok: false, error: `unknown argument ${flag}` };
  }
  if (!LOOPBACK_HOSTS.has(options.upstream.hostname) && !options.allowRemote) {
    return {
      ok: false,
      error: `${options.upstream.hostname} is not loopback. This sends attack traffic: pass --i-own-this-target only for a system you are authorized to test.`,
    };
  }
  return { ok: true, value: options };
}

function isTrafficProfile(value: unknown): value is TrafficProfile {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.name === "string" &&
    typeof candidate.learning === "function" &&
    typeof candidate.measurement === "function"
  );
}

async function loadProfile(path: string | undefined): Promise<Result<TrafficProfile, string>> {
  if (path === undefined) return { ok: true, value: juiceShopProfile };
  try {
    const loaded: unknown = await import(pathToFileURL(resolve(process.cwd(), path)).href);
    const exported =
      typeof loaded === "object" && loaded !== null ? (loaded as Record<string, unknown>).default : undefined;
    if (!isTrafficProfile(exported))
      return { ok: false, error: `${path} must default-export a TrafficProfile` };
    return { ok: true, value: exported };
  } catch (error) {
    return {
      ok: false,
      error: `could not load ${path}: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

async function runBenchArm(
  name: ArmResult["name"],
  options: Options,
  profile: TrafficProfile,
  runDir: string,
): Promise<Result<ArmRun, string>> {
  if (options.docker) {
    say(`[${name}] recreating the target container`);
    const recreated = await composeRecreate(COMPOSE_FILE);
    if (!recreated.ok) return { ok: false, error: `${recreated.error.command}: ${recreated.error.message}` };
  }
  const ready = await waitForHttp(options.upstream, 120_000);
  if (!ready.ok)
    return { ok: false, error: `target not ready at ${ready.error.url}: ${ready.error.lastError}` };

  const arm = await runArm({
    name,
    upstream: options.upstream,
    port: options.port,
    logPath: resolve(runDir, `${name}.access.ndjson`),
    profile,
    seed: options.seed,
    ratePerSecond: options.ratePerSecond,
    tickMs: TICK_MS,
    settleMs: 500,
    say,
  });
  if (!arm.ok) return arm;
  try {
    writeFileSync(resolve(runDir, `${name}.records.json`), JSON.stringify(arm.value.records));
  } catch (error) {
    return { ok: false, error: `writing records: ${error instanceof Error ? error.message : String(error)}` };
  }
  return arm;
}

async function main(): Promise<Result<string, string>> {
  const parsed = parseOptions(process.argv.slice(2));
  if (!parsed.ok) return parsed;
  const options = parsed.value;
  const profile = await loadProfile(options.profilePath);
  if (!profile.ok) return profile;

  const startedAt = new Date();
  const stamp = startedAt.toISOString().replace(/[:.]/g, "-");
  const runDir = resolve(PACKAGE_DIR, ".run", stamp);
  const resultsDir = resolve(PACKAGE_DIR, "results");
  try {
    mkdirSync(runDir, { recursive: true });
    mkdirSync(resultsDir, { recursive: true });
  } catch (error) {
    return {
      ok: false,
      error: `creating output directories: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  const before = await runBenchArm("before", options, profile.value, runDir);
  const after = before.ok ? await runBenchArm("after", options, profile.value, runDir) : before;
  if (options.docker && !options.keepUp) {
    const down = await composeDown(COMPOSE_FILE);
    if (!down.ok) say(`warning: ${down.error.command}: ${down.error.message}`);
  }
  if (!before.ok) return before;
  if (!after.ok) return after;

  const partialState = createFunnelState();
  const partialProfile = compileProfile(before.value.loop.learnerProfile("partial"));
  const partialDecisions = new Map(
    before.value.loop.measured.map((entry) => [
      entry.requestId,
      classifyRequest(partialState, entry.request, partialProfile, DEFAULT_FUNNEL_CONFIG),
    ]),
  );

  const result: BenchResult = {
    startedAt: startedAt.toISOString(),
    target: {
      profile: profile.value.name,
      upstream: options.upstream.href,
      image: options.docker ? JUICE_SHOP_IMAGE : null,
      restartedBetweenArms: options.docker,
    },
    parameters: {
      seed: options.seed,
      ratePerSecond: options.ratePerSecond,
      ban: {
        maxFailures: DEFAULT_FUNNEL_CONFIG.ban.maxFailures,
        windowMs: DEFAULT_FUNNEL_CONFIG.ban.windowMs,
        banMs: DEFAULT_FUNNEL_CONFIG.ban.banMs,
      },
      learner: {
        minResponses: DEFAULT_LEARNER_CONFIG.minResponses,
        minDistinctIps: DEFAULT_LEARNER_CONFIG.minDistinctIps,
      },
      detector: {
        windowMs: BENCH_DETECTOR_CONFIG.windowMs,
        minBaselineWindows: BENCH_DETECTOR_CONFIG.minBaselineWindows,
        minBaselineRequests: BENCH_DETECTOR_CONFIG.minBaselineRequests,
      },
    },
    before: before.value.result,
    after: after.value.result,
    learnedProfile: after.value.profile,
    partialProfileFunnel: funnelByLabel(
      before.value.records,
      partialDecisions,
      summarizeFunnel(partialState),
    ),
  };

  const resultPath = resolve(resultsDir, `${stamp}.json`);
  const reportPath = resolve(PACKAGE_DIR, "REPORT.md");
  try {
    writeFileSync(resultPath, `${JSON.stringify(result, null, 2)}\n`);
    writeFileSync(reportPath, renderReport(result));
  } catch (error) {
    return { ok: false, error: `writing results: ${error instanceof Error ? error.message : String(error)}` };
  }
  return { ok: true, value: `results: ${resultPath}\nreport:  ${reportPath}\nraw logs: ${runDir}` };
}

const outcome = await main();
if (outcome.ok) say(outcome.value);
else {
  process.stderr.write(`benchmark failed: ${outcome.error}\n`);
  process.exitCode = 1;
}
