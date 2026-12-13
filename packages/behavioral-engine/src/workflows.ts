import type { BehaviorStat } from "@immune/policy-schema";
import { type BehavioralEvent, operationKey } from "@immune/shared-types";

export function stats(values: number[]): BehaviorStat {
  const n = values.length;
  values.sort((a, b) => a - b);
  function medianOf(xs: number[]) {
    return ((xs[Math.floor((n - 1) / 2)] ?? 0) + (xs[Math.floor(n / 2)] ?? 0)) / 2;
  }
  const median = medianOf(values);
  return {
    n,
    median,
    mad: medianOf(values.map((x) => Math.abs(x - median)).sort((a, b) => a - b)),
    p95: values[Math.ceil(n * 0.95) - 1] ?? 0,
    p99: values[Math.ceil(n * 0.99) - 1] ?? 0,
  };
}
export function group(events: readonly BehavioralEvent[], key: (e: BehavioralEvent) => string | undefined) {
  const groups = new Map<string, BehavioralEvent[]>();
  for (const e of events) {
    const id = key(e);
    if (id === undefined) continue;
    const g = groups.get(id);
    if (g) g.push(e);
    else groups.set(id, [e]);
  }
  return groups;
}
export function sessions(events: readonly BehavioralEvent[]) {
  return [
    ...group(events, (e) =>
      e.sessionId
        ? JSON.stringify([e.tenantId, e.applicationId, e.appTenantId, e.actorType, e.userId, e.sessionId])
        : undefined,
    ).values(),
  ].map((xs) => xs.sort((a, b) => a.timestamp - b.timestamp));
}
export function bursts(xs: BehavioralEvent[], windowMs = 150) {
  const groups: Set<string>[] = [];
  let start = Number.NEGATIVE_INFINITY;
  for (const e of xs) {
    if (e.timestamp - start > windowMs) {
      groups.push(new Set());
      start = e.timestamp;
    }
    groups.at(-1)!.add(operationKey(e));
  }
  return groups.map((g) => [...g].sort());
}
export function isSensitive(e: BehavioralEvent) {
  return e.sensitivity === "high" || e.sensitivity === "critical";
}
function increment(counts: Map<string, number>, id: string) {
  counts.set(id, (counts.get(id) ?? 0) + 1);
}
export function follows(flows: string[][][]) {
  const counts = new Map<string, Map<string, number>>();
  for (const flow of flows) {
    let prev = ["^"];
    for (const batch of flow) {
      for (const source of prev) {
        const targets = counts.get(source) ?? new Map<string, number>();
        for (const target of batch) increment(targets, target);
        counts.set(source, targets);
      }
      prev = batch;
    }
  }
  return counts;
}
function graph(flows: string[][][]) {
  const edges = [];
  const entryPoints = [];
  for (const [source, row] of follows(flows)) {
    const total = [...row.values()].reduce((a, b) => a + b, 0);
    for (const [target, count] of row) {
      const probability = count / total;
      if (source === "^") entryPoints.push({ id: target, count, probability });
      else edges.push({ source, target, count, probability });
    }
  }
  return { edges, entryPoints: entryPoints.sort((a, b) => b.count - a.count) };
}
export function discoverWorkflows(events: readonly BehavioralEvent[], opts: { concurrencyMs?: number } = {}) {
  const grouped = sessions(events);
  const flows = grouped.map((xs) => bursts(xs, opts.concurrencyMs));
  const nodes = Array.from(group(events, operationKey), ([id, xs]) => ({
    id,
    label: id,
    count: xs.length,
    sensitive: xs.some(isSensitive),
    critical: xs.some((x) => x.sensitivity === "critical"),
  }));
  const { edges, entryPoints } = graph(flows);
  const grams = new Map<string, number>();
  for (const flow of flows) {
    for (let i = 0; i < flow.length; i++) {
      for (let n = 2; n <= 4 && i + n <= flow.length; n++)
        increment(grams, JSON.stringify(flow.slice(i, i + n)));
    }
  }
  const frequentSequences = [...grams]
    .filter(([, count]) => count >= 2)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 100)
    .map(([key, count]) => ({ steps: JSON.parse(key) as string[][], count }));
  const variants = Array.from(
    group(events, (e) => (e.role ? `${e.actorType ?? "human"}:${e.role}` : undefined)),
    ([cohort, xs]) => {
      const subset = sessions(xs);
      return { cohort, sessions: subset.length, ...graph(subset.map((s) => bursts(s, opts.concurrencyMs))) };
    },
  );
  const resourceTypes = Array.from(
    group(events, (e) => e.resourceType),
    ([id, xs]) => ({ id, count: xs.length }),
  ).sort((a, b) => b.count - a.count);
  return {
    nodes,
    edges,
    entryPoints,
    frequentSequences,
    variants,
    resourceTypes,
    rareTransitions: edges.filter((x) => x.probability < 0.02),
    sensitiveOperations: nodes.filter((x) => x.sensitive).map((x) => x.id),
    criticalOperations: nodes.filter((x) => x.critical).map((x) => x.id),
    sessions: grouped.length,
    sessionLength: stats(grouped.map((xs) => xs.length)),
    durationMs: stats(
      grouped.map(
        (xs) =>
          xs.reduce((end, e) => Math.max(end, e.timestamp + (e.durationMs ?? 0)), xs[0]!.timestamp) -
          xs[0]!.timestamp,
      ),
    ),
  };
}
export type WorkflowModel = ReturnType<typeof discoverWorkflows>;
