import type { BehaviorProfile, RiskLevel } from "@immune/policy-schema";
import type { BehavioralEvent } from "@immune/shared-types";

export interface SessionRisk {
  level: RiskLevel;
  score: number;
  signals: { code: string; weight: number; detail: string }[];
  baselineConfidence: number;
}
export interface ScorerOptions {
  maxSessions?: number;
  halfLifeMs?: number;
  inactivityMs?: number;
  concurrencyMs?: number;
}
interface State {
  owner: string;
  last: number;
  start: number;
  previous: Set<string>;
  current: Set<string>;
  minute: { id: string; time: number; status?: number; action?: string; bytes?: number }[];
  resources: Set<string>;
  bytes: number;
  sensitive: number;
  risk: SessionRisk;
}
function initial(owner: string, now: number): State {
  return {
    owner,
    last: now,
    start: now,
    previous: new Set(["^"]),
    current: new Set(),
    minute: [],
    resources: new Set(),
    bytes: 0,
    sensitive: 0,
    risk: { level: "none", score: 0, signals: [], baselineConfidence: 0 },
  };
}

export function createSessionRiskScorer(profile: BehaviorProfile, opts: ScorerOptions = {}) {
  const cache = new Map<string, State>();
  const capacity = Math.max(1, Math.floor(opts.maxSessions ?? 10000));
  const halfLife = Math.max(1, opts.halfLifeMs ?? 120000);
  const min = Math.max(1, profile.minSessionsForConfidence);
  const known = new Set(profile.application.knownOperations);
  const routeModel = profile.application.knownOperations.some((op) => /^[A-Z]+ \//.test(op));
  const cohorts = new Map(
    Object.entries(profile.cohorts).map(([key, value]) => [
      key,
      { value, ops: new Set(value.knownOperations) },
    ]),
  );
  const serviceEvents = [...cohorts].reduce(
    (n, [key, c]) => n + (key.startsWith("service:") ? c.value.events : 0),
    0,
  );
  const residual = new WeakMap<Record<string, number>, number>();
  function transition(row: Record<string, number>, op: string, count: number) {
    if (Object.hasOwn(row, op)) return row[op] ?? 1;
    let p = residual.get(row);
    if (p === undefined) {
      const values = Object.values(row);
      p =
        count > values.length
          ? Math.max(0, 1 - values.reduce((n, x) => n + x, 0)) / (count - values.length)
          : 1;
      residual.set(row, p);
    }
    return p;
  }
  function touch(id: string) {
    const state = cache.get(id);
    if (state) {
      cache.delete(id);
      cache.set(id, state);
    }
    return state;
  }
  function observe(e: BehavioralEvent): SessionRisk {
    const owner = JSON.stringify([e.tenantId, e.applicationId, e.appTenantId, e.actorType, e.userId]);
    const old = e.sessionId ? touch(e.sessionId) : undefined;
    const state =
      old && old.owner === owner && e.timestamp - old.last < (opts.inactivityMs ?? 1800000)
        ? old
        : initial(owner, e.timestamp);
    if (e.sessionId && state !== old) {
      if (!old && cache.size >= capacity) {
        const first = cache.keys().next().value;
        if (first !== undefined) cache.delete(first);
      }
      cache.set(e.sessionId, state);
    }
    const now = Math.max(state.last, e.timestamp);
    const decay = 2 ** (-(now - state.last) / halfLife);
    state.last = now;
    const cohort = e.role ? cohorts.get(`${e.actorType ?? "human"}:${e.role}`) : undefined;
    const base = cohort?.value ?? profile.application;
    const serviceOnly = !cohort && e.actorType !== "service" && serviceEvents >= profile.application.events;
    const confidence = serviceOnly ? 0 : Math.min(1, base.sessions / min) * (cohort ? 1 : 0.65);
    const signals = new Map<string, SessionRisk["signals"][number]>();
    for (const s of state.risk.signals) {
      const weight = s.weight * decay;
      if (weight >= 0.5) signals.set(s.code, { ...s, weight });
    }
    const total = () => Array.from(signals.values()).reduce((sum, s) => sum + s.weight, 0);
    const prior = total();
    function add(code: string, points: number, detail: string) {
      const weight = points * confidence;
      if (weight > 0) signals.set(code, { code, weight, detail });
    }
    // Keep this entry point free of shared-types' schema runtime.
    const op = e.businessAction ?? `${e.method} ${e.normalizedRoute}`;
    state.minute = state.minute.filter((x) => now - x.time < 60000);
    // Identity and operation hooks can refine one request. Count its velocity, bytes and sensitivity once.
    let request = state.minute.find((x) => x.id === e.requestId);
    if (!request) {
      if (state.minute.length >= 512) state.minute.shift();
      request = { id: e.requestId, time: now };
      state.minute.push(request);
    }
    request.status ??= e.statusCode;
    const preliminary =
      !routeModel &&
      !e.businessAction &&
      e.statusCode === undefined &&
      e.sensitivity !== "high" &&
      e.sensitivity !== "critical";
    const newOperation = !preliminary && request.action !== op;
    if (newOperation) {
      request.action = op;
      if (!state.current.size) state.start = now;
      if (now - state.start > (opts.concurrencyMs ?? 150)) {
        state.previous = state.current;
        state.current = new Set();
        state.start = now;
      }
      if (state.current.size < 64) state.current.add(op);
      if (!(cohort?.ops ?? known).has(op)) {
        if (cohort && known.has(op)) add("role-deviation", 20, `${op} absent for ${e.role}`);
        else add("unseen-operation", 15, `${op} absent from baseline`);
      } else {
        let probability = 0;
        for (const prev of state.previous) {
          const row = Object.hasOwn(base.transitions, prev) ? base.transitions[prev] : undefined;
          probability = Math.max(probability, row ? transition(row, op, base.knownOperations.length) : 1);
        }
        if (probability < 0.02)
          add("rare-transition", 15, `P(${op} | previous burst) = ${probability.toPrecision(3)}`);
      }
    }
    const rate = base.eventsPerMinute;
    const limit = Math.max(5, rate.median + 6 * Math.max(1, rate.mad), rate.p99);
    if (rate.n && state.minute.length > limit)
      add("velocity", 28, `${state.minute.length} requests/min > ${limit}`);
    const statuses = state.minute.filter((x) => x.status !== undefined);
    const errors = statuses.reduce((n, x) => n + Number(x.status! >= 400), 0);
    if (errors >= 4 && errors / statuses.length > Math.max(0.25, base.errorRate.p99))
      add("error-burst", 20, `${errors} errors in last minute`);
    if (e.resourceId && state.resources.size < 2048)
      state.resources.add(JSON.stringify([e.resourceType, e.resourceId]));
    const diversity = base.distinctResourcesPerSession;
    if (e.resourceId && diversity.n && state.resources.size > Math.max(4, diversity.p99 + 2))
      add("resource-diversity", 26, `${state.resources.size} resources, p99 ${diversity.p99}`);
    if (request.bytes === undefined && e.responseSize !== undefined) {
      request.bytes = e.responseSize;
      state.bytes += e.responseSize;
    }
    const volume = base.responseBytesPerSession;
    if (e.responseSize && volume.n && state.bytes > Math.max(1024, volume.p99 * 1.5))
      add("response-volume", 20, `${state.bytes} bytes, p99 ${volume.p99}`);
    const hour = new Date(now).getUTCHours();
    if (base.events && (base.activeHoursUtc[hour] ?? 0) / base.events < 0.005)
      add("unusual-hour", 14, `Rare hour ${hour} UTC`);
    const sensitivity = e.sensitivity ?? profile.sensitiveOperations[op];
    if (newOperation && (sensitivity === "high" || sensitivity === "critical")) {
      const stat = base.sensitiveOpsPerSession;
      state.sensitive++;
      if (stat.n && state.sensitive > stat.p99)
        add("sensitive-count", 22, `${state.sensitive} sensitive operations, p99 ${stat.p99}`);
      if (prior >= 35) add("sensitive-escalation", 35, `${op} during elevated risk`);
    }
    const score = Math.min(100, Math.floor(total()));
    state.risk = {
      score,
      level: score >= 65 ? "high" : score >= 35 ? "elevated" : score ? "low" : "none",
      signals: [...signals.values()],
      baselineConfidence: confidence,
    };
    return state.risk;
  }
  return { observe, get: (sessionId: string) => touch(sessionId)?.risk, size: () => cache.size };
}
