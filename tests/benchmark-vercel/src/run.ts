import type { SecurityEnforcer, SecurityPolicy } from "@immune/enforcer-sdk";
import { APP_MANIFEST } from "./app-manifest";
import { type ArmMetrics, computeMetrics } from "./metrics";
import type { Result } from "./result";
import {
  type BenchmarkPolicy,
  type EdgeGroups,
  PROBE_BROWSER_USER_AGENT,
  type ProbeRequest,
  derivePolicies,
  edgeGroups,
  matchesGroups,
} from "./rules";
import {
  type Answer,
  type BenchTarget,
  type Observation,
  type PlannedRequest,
  type TrafficLabel,
  generateTraffic,
  sendRequest,
  verifyTargetIdentity,
} from "./traffic";

export interface RunConfig {
  seed: number;
  /** Requests per arm. */
  requests: number;
  /** Minimum gap between any two requests this run sends, probes included. */
  minIntervalMs: number;
  propagationTimeoutMs: number;
  pollIntervalMs: number;
  /** Caps how many policies are deployed, on top of the provider's own rule limit. */
  maxRules: number | null;
  scannerUserAgents: readonly string[];
}

export interface RunDeps {
  enforcer: SecurityEnforcer;
  target: BenchTarget;
  fetch: typeof fetch;
  onProgress?: (message: string) => void;
}

export interface ArmResult {
  startedAt: string;
  durationMs: number;
  metrics: ArmMetrics;
  observations: Observation[];
}

export interface PolicyRecord {
  id: string;
  title: string;
  rationale: string;
  scope: SecurityPolicy["scope"];
  conditions: SecurityPolicy["conditions"] | null;
  deployed: boolean;
  resourceId: string | null;
  /** Why it was not deployed: over the rule budget, or the provider's error. */
  notDeployedReason: string | null;
  /** From the first deploy call until the edge first stopped this policy's probe. */
  firstBlockedMs: number | null;
}

export interface EffectTiming {
  /** From the first deploy call until every probe was stopped in two consecutive rounds. */
  ms: number | null;
  timedOut: boolean;
  deployCallsMs: number;
  pollIntervalMs: number;
}

export interface RollbackReport {
  policies: { id: string; rolledBack: boolean; status: string; error: string | null }[];
  appHealthy: boolean;
  /** From the first rollback call until the app answered 200 and no probe was stopped, twice in a row. */
  restoredMs: number | null;
  timedOut: boolean;
  clean: boolean;
}

export interface CoverageRow {
  label: TrafficLabel;
  category: string;
  planned: number;
  /** Planned requests that at least one deployed policy matches, evaluated locally on the translated rule. */
  matchedByDeployedPolicy: number;
}

export interface BenchmarkResults {
  startedAt: string;
  finishedAt: string;
  targetHost: string;
  config: { seed: number; requestsPerArm: number; minIntervalMs: number; propagationTimeoutMs: number };
  provider: { name: string; ruleLimit: number | null; ruleBudget: number | null };
  policies: PolicyRecord[];
  coverage: CoverageRow[];
  deployToEffect: EffectTiming;
  arms: { before: ArmResult; after: ArmResult };
  rollback: RollbackReport;
}

export interface RunFailure {
  stage: "derive" | "preflight" | "before" | "after";
  message: string;
  rollback: RollbackReport | null;
}

const MAX_CONSECUTIVE_ERRORS = 10;
const HEALTH_PROBE: ProbeRequest = { method: "GET", path: "/api/health", userAgent: PROBE_BROWSER_USER_AGENT };

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const describe = (e: unknown) => (e instanceof Error ? e.message : "unknown error");

interface Context {
  config: RunConfig;
  deps: RunDeps;
  pace: () => Promise<void>;
  progress: (message: string) => void;
}

function createPacer(minIntervalMs: number) {
  let last = 0;
  return async () => {
    const wait = last + minIntervalMs - Date.now();
    if (wait > 0) await sleep(wait);
    last = Date.now();
  };
}

async function runArm(name: string, plan: readonly PlannedRequest[], ctx: Context): Promise<Result<ArmResult>> {
  const startedAt = new Date().toISOString();
  const started = Date.now();
  const observations: Observation[] = [];
  let consecutiveErrors = 0;
  ctx.progress(`${name} arm: sending ${plan.length} requests`);
  for (const planned of plan) {
    await ctx.pace();
    const answer = await sendRequest(ctx.deps.target, planned, ctx.deps.fetch);
    const { index, label, category, method, path } = planned;
    observations.push({ index, label, category, method, path, ...answer });
    consecutiveErrors = answer.outcome === "error" ? consecutiveErrors + 1 : 0;
    // A target that stopped answering is not being measured any more; keep the request budget for the rollback.
    if (consecutiveErrors >= MAX_CONSECUTIVE_ERRORS)
      return { ok: false, error: `${name} arm aborted after ${consecutiveErrors} consecutive requests without an HTTP response` };
  }
  return {
    ok: true,
    value: { startedAt, durationMs: Date.now() - started, metrics: computeMetrics(observations), observations },
  };
}

interface Watch {
  id: string;
  probe: ProbeRequest;
  satisfied: (answer: Answer) => boolean;
}

interface WatchResult {
  ms: number | null;
  timedOut: boolean;
  firstSatisfiedMs: Map<string, number>;
}

async function watchUntil(watches: readonly Watch[], since: number, ctx: Context): Promise<WatchResult> {
  const firstSatisfiedMs = new Map<string, number>();
  let streak = 0;
  let ms: number | null = null;
  const pollStarted = Date.now();
  for (;;) {
    let all = true;
    for (const { id, probe, satisfied } of watches) {
      await ctx.pace();
      const answer = await sendRequest(
        ctx.deps.target,
        { method: probe.method, path: probe.path, headers: { "user-agent": probe.userAgent } },
        ctx.deps.fetch,
      );
      if (!satisfied(answer)) all = false;
      else if (!firstSatisfiedMs.has(id)) firstSatisfiedMs.set(id, Date.now() - since);
    }
    if (all) {
      if (streak === 0) ms = Date.now() - since;
      // Propagation is eventual and per region: one clean round can still be followed by a miss.
      if (++streak >= 2) return { ms, timedOut: false, firstSatisfiedMs };
    } else {
      streak = 0;
      ms = null;
    }
    if (Date.now() - pollStarted > ctx.config.propagationTimeoutMs) return { ms: null, timedOut: true, firstSatisfiedMs };
    await sleep(ctx.config.pollIntervalMs);
  }
}

/** Removes every benchmark policy from the provider. Never throws: it runs from a `finally`. */
export async function rollbackPolicies(
  enforcer: SecurityEnforcer,
  policies: readonly BenchmarkPolicy[],
  retryDelayMs: number,
): Promise<RollbackReport["policies"]> {
  const entries: RollbackReport["policies"] = [];
  for (const { policy } of policies) {
    let error: string | null = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const receipt = await enforcer.rollbackPolicy(policy.id);
        error = receipt.ok ? null : receipt.error;
      } catch (e) {
        error = describe(e);
      }
      if (error === null) break;
      await sleep(retryDelayMs);
    }
    let status = "unknown";
    try {
      const current = await enforcer.getPolicyStatus(policy.id);
      status = current.status;
      if (current.error) error = error ?? current.error;
    } catch (e) {
      error = error ?? describe(e);
    }
    entries.push({ id: policy.id, rolledBack: error === null, status, error });
  }
  return entries;
}

async function rollbackAndVerify(
  policies: readonly BenchmarkPolicy[],
  deployed: ReadonlySet<string>,
  ctx: Context,
): Promise<RollbackReport> {
  const started = Date.now();
  // Every derived policy, not only the ones this run saw deployed: an insert can land after its call failed.
  const entries = await rollbackPolicies(ctx.deps.enforcer, policies, ctx.config.pollIntervalMs);
  const open = (answer: Answer) => answer.outcome === "app" || answer.outcome === "platform";
  let restored: WatchResult;
  try {
    restored = await watchUntil(
      [
        { id: "app-health", probe: HEALTH_PROBE, satisfied: (a) => a.status === 200 && a.outcome === "app" },
        ...policies.filter((p) => deployed.has(p.policy.id)).map((p) => ({ id: p.policy.id, probe: p.probe, satisfied: open })),
      ],
      started,
      ctx,
    );
  } catch {
    restored = { ms: null, timedOut: true, firstSatisfiedMs: new Map() };
  }
  const absent = entries.every((entry) => entry.rolledBack && entry.status === "absent");
  return {
    policies: entries,
    appHealthy: restored.firstSatisfiedMs.has("app-health"),
    restoredMs: restored.ms,
    timedOut: restored.timedOut,
    clean: absent && !restored.timedOut,
  };
}

interface Measured {
  timing: EffectTiming;
  firstBlockedMs: Map<string, number>;
  after: ArmResult;
}

async function deployAndMeasure(
  selected: readonly BenchmarkPolicy[],
  plan: readonly PlannedRequest[],
  records: Map<string, PolicyRecord>,
  deployed: Set<string>,
  ctx: Context,
): Promise<Result<Measured>> {
  const deployStarted = Date.now();
  for (const { policy } of selected) {
    const record = records.get(policy.id);
    if (!record) throw new Error(`No record for policy ${policy.id}`);
    let failure: string | null = null;
    try {
      const receipt = await ctx.deps.enforcer.deployPolicy(policy);
      if (receipt.ok) record.resourceId = receipt.resourceId;
      else failure = receipt.error;
    } catch (e) {
      failure = describe(e);
    }
    if (failure === null) {
      deployed.add(policy.id);
      record.deployed = true;
    } else record.notDeployedReason = failure;
    ctx.progress(`deploy ${policy.id}: ${failure ?? "active"}`);
  }
  const deployCallsMs = Date.now() - deployStarted;
  if (!deployed.size) return { ok: false, error: "No policy could be deployed, so there is no after arm to measure" };

  const effect = await watchUntil(
    selected
      .filter((p) => deployed.has(p.policy.id))
      .map((p) => ({ id: p.policy.id, probe: p.probe, satisfied: (answer: Answer) => answer.outcome === "edge" })),
    deployStarted,
    ctx,
  );
  ctx.progress(effect.timedOut ? "propagation: timed out, measuring anyway" : `propagation: in effect after ${effect.ms} ms`);

  const after = await runArm("after", plan, ctx);
  if (!after.ok) return after;
  return {
    ok: true,
    value: {
      timing: { ms: effect.ms, timedOut: effect.timedOut, deployCallsMs, pollIntervalMs: ctx.config.pollIntervalMs },
      firstBlockedMs: effect.firstSatisfiedMs,
      after: after.value,
    },
  };
}

function coverage(plan: readonly PlannedRequest[], groups: readonly EdgeGroups[]): CoverageRow[] {
  const rows = new Map<string, CoverageRow>();
  for (const request of plan) {
    const key = `${request.label}:${request.category}`;
    const row = rows.get(key) ?? { label: request.label, category: request.category, planned: 0, matchedByDeployedPolicy: 0 };
    row.planned++;
    const edgeRequest = { method: request.method, path: request.path, userAgent: request.headers["user-agent"] ?? "" };
    if (groups.some((g) => matchesGroups(g, edgeRequest))) row.matchedByDeployedPolicy++;
    rows.set(key, row);
  }
  return [...rows.values()].sort((a, b) => a.label.localeCompare(b.label) || a.category.localeCompare(b.category));
}

export async function runBenchmark(
  config: RunConfig,
  deps: RunDeps,
): Promise<Result<BenchmarkResults, RunFailure>> {
  const startedAt = new Date().toISOString();
  const fail = (stage: RunFailure["stage"], message: string, rollback: RollbackReport | null = null) =>
    ({ ok: false, error: { stage, message, rollback } }) as const;
  const ctx: Context = {
    config,
    deps,
    pace: createPacer(config.minIntervalMs),
    progress: (message) => deps.onProgress?.(message),
  };

  const derived = derivePolicies(APP_MANIFEST, { scannerUserAgents: config.scannerUserAgents });
  if (!derived.ok) return fail("derive", derived.error);
  const policies = derived.value;
  const plan = generateTraffic({ seed: config.seed, total: config.requests });

  const identity = await verifyTargetIdentity(deps.target, deps.fetch);
  if (!identity.ok) return fail("preflight", identity.error);

  for (const { policy } of policies) {
    let status: string;
    try {
      status = (await deps.enforcer.getPolicyStatus(policy.id)).status;
    } catch (e) {
      return fail("preflight", `Could not read the status of ${policy.id}: ${describe(e)}`);
    }
    if (status !== "absent")
      return fail(
        "preflight",
        `Policy ${policy.id} is "${status}" before the run; the before arm would not be the bare project. Run bench:rollback and retry.`,
      );
  }

  let provider: BenchmarkResults["provider"];
  try {
    const capabilities = await deps.enforcer.capabilities();
    const limits = [capabilities.ruleLimit, config.maxRules].filter((n): n is number => n !== null);
    provider = { name: capabilities.provider, ruleLimit: capabilities.ruleLimit, ruleBudget: limits.length ? Math.min(...limits) : null };
  } catch (e) {
    return fail("preflight", `Could not read provider capabilities: ${describe(e)}`);
  }
  const budget = provider.ruleBudget ?? policies.length;
  const selected = policies.slice(0, budget);
  const records = new Map<string, PolicyRecord>(
    policies.map(({ policy, rationale }, i) => [
      policy.id,
      {
        id: policy.id,
        title: policy.title,
        rationale,
        scope: policy.scope,
        conditions: policy.conditions ?? null,
        deployed: false,
        resourceId: null,
        notDeployedReason: i < budget ? null : `Over the rule budget of ${budget}`,
        firstBlockedMs: null,
      },
    ]),
  );

  const before = await runArm("before", plan, ctx);
  if (!before.ok) return fail("before", before.error);

  const deployed = new Set<string>();
  let measured: Result<Measured>;
  let rollback: RollbackReport;
  try {
    measured = await deployAndMeasure(selected, plan, records, deployed, ctx);
  } finally {
    rollback = await rollbackAndVerify(policies, deployed, ctx);
    ctx.progress(`rollback: ${rollback.clean ? "clean" : "NOT CLEAN, check the firewall rules of the project"}`);
  }
  if (!measured.ok) return fail("after", measured.error, rollback);

  for (const [id, ms] of measured.value.firstBlockedMs) {
    const record = records.get(id);
    if (record) record.firstBlockedMs = ms;
  }
  const deployedGroups = policies
    .filter((p) => deployed.has(p.policy.id))
    .map((p) => edgeGroups(p.policy))
    .filter((g): g is EdgeGroups => g !== undefined);
  return {
    ok: true,
    value: {
      startedAt,
      finishedAt: new Date().toISOString(),
      targetHost: deps.target.host,
      config: {
        seed: config.seed,
        requestsPerArm: config.requests,
        minIntervalMs: config.minIntervalMs,
        propagationTimeoutMs: config.propagationTimeoutMs,
      },
      provider,
      policies: [...records.values()],
      coverage: coverage(plan, deployedGroups),
      deployToEffect: measured.value.timing,
      arms: { before: before.value, after: measured.value.after },
      rollback,
    },
  };
}
