import type { BehaviorProfile, CohortProfile } from "@immune/policy-schema";
import { type BehavioralEvent, operationKey } from "@immune/shared-types";
import { bursts, follows, group, isSensitive, sessions, stats } from "./workflows";

type Ids = ReadonlySet<string> | readonly string[];
export interface BaselineOptions {
  baselineId?: string;
  baselineRevision?: number;
  generatedAt?: number;
  minSessionsForConfidence?: number;
  excludeSessionIds?: Ids;
  incidentSessionIds?: Ids;
  highRiskSessionIds?: Ids;
  testSessionIds?: Ids;
  lowQualityRequestIds?: Ids;
  exclude?: (event: BehavioralEvent) => boolean;
  concurrencyMs?: number;
}
export function peakMinute(xs: BehavioralEvent[]) {
  let first = 0;
  let peak = 0;
  for (const [i, e] of xs.entries()) {
    while (e.timestamp - xs[first]!.timestamp >= 60000) first++;
    peak = Math.max(peak, i - first + 1);
  }
  return peak;
}
function cohort(events: readonly BehavioralEvent[], windowMs?: number): CohortProfile {
  const grouped = sessions(events);
  const knownOperations = [...group(events, operationKey)]
    .sort((a, b) => b[1].length - a[1].length)
    .slice(0, 2000)
    .map(([key]) => key);
  const known = new Set(knownOperations);
  const activeHoursUtc = Array<number>(24).fill(0);
  for (const e of events) {
    const hour = new Date(e.timestamp).getUTCHours();
    activeHoursUtc[hour] = (activeHoursUtc[hour] ?? 0) + 1;
  }
  const transitions: CohortProfile["transitions"] = Object.create(null);
  for (const [source, row] of follows(grouped.map((xs) => bursts(xs, windowMs)))) {
    if (source !== "^" && !known.has(source)) continue;
    const observed = [...row].filter(([k]) => known.has(k));
    const denominator = known.size + observed.reduce((total, [, n]) => total + n, 0);
    // Large vocabularies store only observed edges. Residual mass is uniform over absent targets.
    transitions[source] = Object.fromEntries(
      (known.size <= 128 ? knownOperations : observed.map(([k]) => k)).map((k) => [
        k,
        ((row.get(k) ?? 0) + 1) / denominator,
      ]),
    );
  }
  const errors: number[] = [];
  const resources: number[] = [];
  const sizes: number[] = [];
  const sensitive: number[] = [];
  for (const xs of grouped) {
    const statuses = xs.filter((e) => e.statusCode !== undefined);
    if (statuses.length) errors.push(statuses.filter((e) => e.statusCode! >= 400).length / statuses.length);
    if (xs.some((e) => e.resourceId))
      resources.push(
        new Set(xs.filter((e) => e.resourceId).map((e) => JSON.stringify([e.resourceType, e.resourceId])))
          .size,
      );
    if (xs.some((e) => e.responseSize !== undefined))
      sizes.push(xs.reduce((n, e) => n + (e.responseSize ?? 0), 0));
    if (xs.some((e) => e.sensitivity !== undefined)) sensitive.push(xs.filter(isSensitive).length);
  }
  return {
    events: events.length,
    sessions: grouped.length,
    knownOperations,
    activeHoursUtc,
    transitions,
    eventsPerMinute: stats(grouped.map(peakMinute)),
    eventsPerSession: stats(grouped.map((xs) => xs.length)),
    sensitiveOpsPerSession: stats(sensitive),
    distinctResourcesPerSession: stats(resources),
    responseBytesPerSession: stats(sizes),
    errorRate: stats(errors),
  };
}
// Deployment history stays in the offline model. The bundle schema strips it from runtime profiles.
export type TrainedProfile = BehaviorProfile & {
  training?: { deployments: string[]; endpoints: string[]; windowStart?: number; windowEnd?: number };
};
const endpoint = (e: BehavioralEvent) => `${e.method} ${e.normalizedRoute}`;
export function buildBaseline(
  events: readonly BehavioralEvent[],
  opts: BaselineOptions = {},
): TrainedProfile {
  const excluded = new Set(
    [opts.excludeSessionIds, opts.incidentSessionIds, opts.highRiskSessionIds, opts.testSessionIds].flatMap(
      (ids) => (ids ? [...ids] : []),
    ),
  );
  const bad = new Set(opts.lowQualityRequestIds);
  const clean = events.filter(
    (e) => !(e.sessionId && excluded.has(e.sessionId)) && !bad.has(e.requestId) && !opts.exclude?.(e),
  );
  const cohorts = Object.fromEntries(
    Array.from(
      group(clean, (e) =>
        e.role || e.actorType === "service" ? `${e.actorType ?? "human"}:${e.role ?? ""}` : undefined,
      ),
      ([key, xs]) => [key, cohort(xs, opts.concurrencyMs)],
    ),
  );
  const sensitiveOperations: BehaviorProfile["sensitiveOperations"] = Object.create(null);
  const rank = { low: 0, medium: 1, high: 2, critical: 3 };
  for (const e of clean) {
    const op = operationKey(e);
    const s = e.sensitivity;
    const prior = sensitiveOperations[op];
    if (s && (!prior || rank[s] > rank[prior])) sensitiveOperations[op] = s;
  }
  const generatedAt = opts.generatedAt ?? clean.reduce((max, e) => Math.max(e.timestamp, max), 0);
  return {
    training: {
      deployments: [...new Set(clean.flatMap((e) => (e.deploymentId ? [e.deploymentId] : [])))],
      endpoints: [...new Set(clean.map(endpoint))],
      windowStart: clean.length
        ? clean.reduce((t, e) => Math.min(t, e.timestamp), Number.POSITIVE_INFINITY)
        : undefined,
      windowEnd: clean.length
        ? clean.reduce((t, e) => Math.max(t, e.timestamp), Number.NEGATIVE_INFINITY)
        : undefined,
    },
    baselineId: opts.baselineId ?? `baseline-${generatedAt}`,
    baselineRevision: opts.baselineRevision ?? 1,
    generatedAt,
    minSessionsForConfidence: opts.minSessionsForConfidence ?? 30,
    application: cohort(clean, opts.concurrencyMs),
    cohorts,
    sensitiveOperations,
  };
}

export function compareBaselines(a: BehaviorProfile, b: BehaviorProfile) {
  const diff = (xs: string[], ys: string[]) => xs.filter((x) => !ys.includes(x));
  const before = a.application;
  const after = b.application;
  return {
    addedOperations: diff(after.knownOperations, before.knownOperations),
    removedOperations: diff(before.knownOperations, after.knownOperations),
    addedCohorts: diff(Object.keys(b.cohorts), Object.keys(a.cohorts)),
    removedCohorts: diff(Object.keys(a.cohorts), Object.keys(b.cohorts)),
    sessionDelta: after.sessions - before.sessions,
    velocityDelta: after.eventsPerMinute.median - before.eventsPerMinute.median,
    sensitivityChanges: Object.keys(b.sensitiveOperations).filter(
      (k) => b.sensitiveOperations[k] !== a.sensitiveOperations[k],
    ),
  };
}
export function detectDrift(
  profile: TrainedProfile,
  recentEvents: readonly BehavioralEvent[],
  knownDeployments: readonly string[] | undefined = profile.training?.deployments,
) {
  const recent = buildBaseline(recentEvents);
  const delta = compareBaselines(profile, recent);
  const deployments = [...group(recentEvents, (e) => e.deploymentId).keys()];
  const versionChanges = knownDeployments
    ? deployments.filter((x) => !knownDeployments.includes(x))
    : deployments.slice(1);
  const knownEndpoints = new Set(profile.training?.endpoints);
  const newEndpoints = profile.training
    ? (recent.training?.endpoints ?? []).filter((x) => !knownEndpoints.has(x))
    : delta.addedOperations.filter((x) => /^[A-Z]+ \//.test(x));
  const suspiciousShifts: string[] = [];
  for (const [key, now] of [
    ["application", recent.application] as const,
    ...Object.entries(recent.cohorts),
  ]) {
    const before = key === "application" ? profile.application : profile.cohorts[key];
    if (!before || before.sessions < profile.minSessionsForConfidence || !now.sessions) continue;
    for (const metric of [
      "eventsPerMinute",
      "distinctResourcesPerSession",
      "responseBytesPerSession",
      "sensitiveOpsPerSession",
      "errorRate",
    ] as const) {
      const baseline = before[metric];
      const current = now[metric];
      if (
        baseline.n &&
        current.n &&
        current.median > Math.max(baseline.p99, baseline.median + 6 * baseline.mad)
      )
        suspiciousShifts.push(`${key}.${metric}`);
    }
  }
  return { ...delta, newEndpoints, versionChanges, suspiciousShifts, deployments };
}

export type BaselineComparison = ReturnType<typeof compareBaselines>;
export type DriftReport = ReturnType<typeof detectDrift>;
