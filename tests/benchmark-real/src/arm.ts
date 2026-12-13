import type { FunnelConfig } from "@immune/traffic-funnel";
import type { AppProfile } from "@immune/traffic-funnel/profile";
import { emptyRuleSet } from "./edge-rules";
import type { ContainsRule, EdgeRuleSet } from "./edge-rules";
import { startEdgeProxy } from "./edge.local-adapter";
import { GENERIC_RULES } from "./generic-rules";
import { type ImmuneLoop, createImmuneLoop } from "./immune-loop";
import { computeArmMetrics, funnelByLabel } from "./metrics";
import type { ArmResult } from "./report";
import type { Result } from "./result";
import { type RequestRecord, type TrafficProfile, runTraffic } from "./traffic";

export interface ArmOptions {
  /** "before": generic rules only, Immune observes. "after": Immune's derived rules are applied to the edge. */
  name: ArmResult["name"];
  upstream: URL;
  port: number;
  logPath: string;
  profile: TrafficProfile;
  seed: number;
  ratePerSecond: number;
  /** How often the access log is read and reacted to. */
  tickMs: number;
  /** Wait after each phase for the last access records to reach the log file. */
  settleMs: number;
  funnel?: FunnelConfig;
  /** Default: `name === "after"`. */
  enforce?: boolean;
  coldStart?: boolean;
  /** Static rule set of the edge. Default: `GENERIC_RULES`. */
  staticRules?: readonly ContainsRule[];
  /** Rules already in place when the arm starts (accumulated from earlier use). */
  seedRules?: (rules: EdgeRuleSet) => void;
  say?: (line: string) => void;
}

export interface ArmRun {
  result: ArmResult;
  records: RequestRecord[];
  loop: ImmuneLoop;
  profile: AppProfile;
}

function sleep(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms));
}

export async function runArm(options: ArmOptions): Promise<Result<ArmRun, string>> {
  const { name, logPath } = options;
  const say = options.say ?? (() => {});
  const rules = emptyRuleSet(options.staticRules ?? GENERIC_RULES);
  options.seedRules?.(rules);
  const started = await startEdgeProxy({ upstream: options.upstream, port: options.port, logPath, rules });
  if (!started.ok) return { ok: false, error: `edge proxy: ${JSON.stringify(started.error)}` };
  const proxy = started.value;
  const loop = createImmuneLoop({
    logPath,
    rules,
    enforce: options.enforce ?? name === "after",
    coldStart: options.coldStart,
    funnel: options.funnel,
  });
  const traffic = { baseUrl: proxy.url, ratePerSecond: options.ratePerSecond, requestTimeoutMs: 15_000 };
  const fail = async (error: string): Promise<Result<ArmRun, string>> => {
    await proxy.close();
    return { ok: false, error };
  };

  say(`[${name}] learning phase (legitimate traffic only)`);
  const learningRecords = await runTraffic(options.profile.learning(options.seed), traffic);
  await sleep(options.settleMs);
  const learned = loop.finishLearning();
  if (!learned.ok) return fail(`reading ${logPath}: ${learned.error.message}`);
  say(
    `[${name}] learned ${learned.value.profile.endpoints.length} endpoints from ${learned.value.learnedFrom} requests`,
  );

  say(`[${name}] measurement phase (legitimate + attack traffic)`);
  let tickError: string | undefined;
  const timer = setInterval(() => {
    const ticked = loop.tick();
    if (!ticked.ok) tickError = ticked.error.message;
  }, options.tickMs);
  const measurementStartedAt = Date.now();
  const records = await runTraffic(options.profile.measurement(options.seed), traffic);
  const measurementDurationMs = Date.now() - measurementStartedAt;
  clearInterval(timer);
  await sleep(options.settleMs);
  const finished = loop.finish();
  if (!finished.ok) return fail(`reading ${logPath}: ${finished.error.message}`);
  if (tickError !== undefined) return fail(`reading ${logPath}: ${tickError}`);
  await proxy.close();

  const { profile: learnedProfile, ...learning } = learned.value;
  return {
    ok: true,
    value: {
      records,
      loop,
      profile: learnedProfile,
      result: {
        name,
        learning: {
          ...learning,
          endpointsLearned: learnedProfile.endpoints.length,
          legitBlockedWhileLearning: learningRecords.filter((record) => record.blockedByEdge).length,
        },
        metrics: computeArmMetrics({ records, appliedRules: loop.applied, deniedBy: loop.deniedBy }),
        funnel: funnelByLabel(records, loop.decisions, loop.funnelSummary()),
        appliedRules: loop.applied,
        proposals: loop.proposals,
        proxy: { ...proxy.stats },
        invalidLogLines: loop.invalidLines(),
        measurementDurationMs,
      },
    },
  };
}
