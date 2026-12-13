import type { Queryable } from "@fence/db";
import { codeInventories } from "@fence/db/schema";
import { DEFAULT_DETECTOR_CONFIG } from "@fence/log-drain/detector";
import { networkCidr, parseIp } from "@fence/log-drain/ip";
import type { NormalizedLogEntry } from "@fence/log-drain/vercel";
import type { Manifest } from "@fence/repo-inventory/contract";
import { classifyRequest, createFunnelState, DEFAULT_FUNNEL_CONFIG, type FunnelConfig, type FunnelDecision, type FunnelState, type FunnelSummary, restoreFunnelState, snapshotFunnelState, summarizeFunnel } from "@fence/traffic-funnel";
import { type AppProfile, buildProfile, compileProfile, createLearnerState, DEFAULT_LEARNER_CONFIG, type LearnerConfig, type LearnerState, observeRequest, profileFromManifest, restoreLearnerState, snapshotLearnerState } from "@fence/traffic-funnel/profile";
import { staticInactive } from "@fence/alarms";
import type { BaselineWindow, SourceCapabilities } from "@fence/alarms/types";
import { normalizeRoute } from "@fence/traffic-funnel/profile";
import { and, eq } from "drizzle-orm";
import { z } from "zod";

/** The snapshot is rewritten with every batch, so the state a scanner can inflate is kept well under the package defaults. */
export const FUNNEL_CONFIG: FunnelConfig = { ...DEFAULT_FUNNEL_CONFIG, ban: { ...DEFAULT_FUNNEL_CONFIG.ban, maxTrackedIps: 2000 } };
const LEARNER_CONFIG: LearnerConfig = { ...DEFAULT_LEARNER_CONFIG, maxEndpoints: 1000 };
const WINDOW_MS = 5 * 60_000;
const WINDOWS_KEPT = 12;
const REVIEW_KEPT = 50;
const MAX_SAMPLE_PATH = 120;
const MAX_DETAIL = 240;
/** Routes tallied per window for the A5 baseline; past this, a window's further routes are not tallied. */
const MAX_ROUTES_PER_WINDOW = 200;
const CLOSED_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] as const;

const count = z.number().int().nonnegative();
/** `routes`: per normalized route, [requests, 5xx answers]. Absent on windows stored before it existed. */
const tallySchema = z.object({ total: count, stage1: z.record(count), stage2Allowed: count, stage2: z.record(count), stage3: z.record(count), routes: z.record(z.tuple([count, count])).optional() });
type Tally = z.infer<typeof tallySchema>;

const reviewSchema = z.object({ at: z.number(), method: z.string(), path: z.string(), status: z.number(), network: z.string().nullable(), reason: z.string(), detail: z.string() });
export type ReviewSample = z.infer<typeof reviewSchema>;

const profileInfoSchema = z.discriminatedUnion("source", [
  z.object({ source: z.literal("code"), coverage: z.enum(["complete", "partial"]), endpoints: count, commit: z.string(), repository: z.string() }),
  z.object({ source: z.literal("learned"), coverage: z.literal("partial"), endpoints: count, observed: count }),
]);
export type ProfileInfo = z.infer<typeof profileInfoSchema>;

const storedSchema = z.object({
  version: z.literal(1),
  funnel: z.unknown(),
  learner: z.unknown(),
  windows: z.array(z.object({ start: z.number(), tally: tallySchema })),
  review: z.array(reviewSchema),
  // Absent in snapshots written before the edge readout existed.
  blocked: z.record(reviewSchema).default({}),
  profile: profileInfoSchema.nullable(),
});

export interface FunnelRuntime {
  funnel: FunnelState;
  learner: LearnerState;
  windows: { start: number; tally: Tally }[];
  review: ReviewSample[];
  /** The last request blocked per floor 1 rule or floor 2 reason, keyed like the counters. Bounded by the signature list. */
  blocked: Record<string, ReviewSample>;
  profile: ProfileInfo | null;
}

const emptyTally = (): Tally => ({ total: 0, stage1: {}, stage2Allowed: 0, stage2: {}, stage3: {} });
export const emptyFunnel = (): FunnelRuntime => ({ funnel: createFunnelState(), learner: createLearnerState(), windows: [], review: [], blocked: {}, profile: null });

/** Null when the stored snapshot cannot be read; the caller starts over, as it does for the detector. */
export function restoreFunnel(stored: unknown): FunnelRuntime | null {
  if (stored === null || stored === undefined) return emptyFunnel();
  const parsed = storedSchema.safeParse(stored);
  if (!parsed.success) return null;
  const funnel = restoreFunnelState(parsed.data.funnel);
  const learner = restoreLearnerState(parsed.data.learner);
  if (!funnel.ok || !learner.ok) return null;
  return { funnel: funnel.value, learner: learner.value, windows: parsed.data.windows, review: parsed.data.review, blocked: parsed.data.blocked, profile: parsed.data.profile };
}

export const snapshotFunnel = (runtime: FunnelRuntime): z.infer<typeof storedSchema> => ({
  version: 1,
  funnel: snapshotFunnelState(runtime.funnel),
  learner: snapshotLearnerState(runtime.learner),
  windows: runtime.windows,
  review: runtime.review,
  blocked: runtime.blocked,
  profile: runtime.profile,
});

function bump(record: Record<string, number>, key: string): void {
  record[key] = (record[key] ?? 0) + 1;
}

/** Same bucketing as the package's own counters, kept per time window. */
function tally(into: Tally, decision: FunnelDecision): void {
  into.total += 1;
  if (decision.stage === 1) bump(into.stage1, decision.ruleId ?? decision.reason);
  else if (decision.stage === 3) bump(into.stage3, decision.reason);
  else if (decision.verdict === "allow") into.stage2Allowed += 1;
  else bump(into.stage2, decision.reason);
}

/** The counter a blocked decision lands in: the rule id at floor 1, the reason at floor 2. */
const blockedKey = (decision: FunnelDecision): string => (decision.stage === 1 ? (decision.ruleId ?? decision.reason) : decision.reason);

const sum = (record: Record<string, number>): number => Object.values(record).reduce((a, b) => a + b, 0);
const sorted = (record: Record<string, number>): Record<string, number> => Object.fromEntries(Object.entries(record).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));

function summaryOf(t: Tally): FunnelSummary {
  const review = sum(t.stage3);
  return {
    total: t.total,
    stage1: { blocked: sum(t.stage1), byRule: sorted(t.stage1) },
    stage2: { allowed: t.stage2Allowed, flagged: sum(t.stage2), byReason: sorted(t.stage2) },
    stage3: { review, byReason: sorted(t.stage3) },
    reviewRate: t.total === 0 ? 0 : review / t.total,
  };
}

function merge(into: Tally, from: Tally): void {
  into.total += from.total;
  into.stage2Allowed += from.stage2Allowed;
  for (const key of ["stage1", "stage2", "stage3"] as const) for (const [k, n] of Object.entries(from[key])) into[key][k] = (into[key][k] ?? 0) + n;
}

interface CodeManifest {
  commit: string;
  repository: string;
  manifest: Manifest;
}

export async function currentManifest(q: Queryable, tenantId: string, applicationId: string): Promise<CodeManifest | null> {
  const [row] = await q.select({ commit: codeInventories.commit, repository: codeInventories.repository, manifest: codeInventories.manifest }).from(codeInventories).where(and(eq(codeInventories.applicationId, applicationId), eq(codeInventories.tenantId, tenantId))).limit(1);
  // Validated with ManifestSchema when it was received.
  return row ? { commit: row.commit, repository: row.repository, manifest: row.manifest as Manifest } : null;
}

/**
 * What the application answers per route according to its code. The same closure the method proposals use: HEAD
 * wherever GET is declared and OPTIONS everywhere, so the funnel and the proposed rules never disagree.
 */
export function manifestEndpoints(manifest: Manifest): { method: string; route: string }[] {
  const byRoute = new Map<string, Set<string>>();
  for (const endpoint of manifest.endpoints) {
    const methods = byRoute.get(endpoint.route) ?? new Set<string>();
    if (endpoint.method === "ALL") for (const m of CLOSED_METHODS) methods.add(m);
    else methods.add(endpoint.method);
    byRoute.set(endpoint.route, methods);
  }
  const out: { method: string; route: string }[] = [];
  for (const [route, methods] of byRoute) {
    if (methods.has("GET")) methods.add("HEAD");
    methods.add("OPTIONS");
    for (const method of methods) out.push({ method, route });
  }
  return out;
}

function chooseProfile(code: CodeManifest | null, learner: LearnerState): { profile: AppProfile; info: ProfileInfo } {
  if (code && code.manifest.endpoints.length > 0) {
    // A truncated scan is not the whole application, so absence from it proves nothing.
    const coverage = code.manifest.stats.truncated ? "partial" : "complete";
    const profile = profileFromManifest(manifestEndpoints(code.manifest), coverage);
    return { profile, info: { source: "code", coverage, endpoints: new Set(profile.endpoints.map((e) => e.route)).size, commit: code.commit, repository: code.repository } };
  }
  const profile = buildProfile(learner, LEARNER_CONFIG);
  return { profile, info: { source: "learned", coverage: "partial", endpoints: profile.endpoints.length, observed: learner.observed } };
}

export interface FunnelBatch {
  summary: FunnelSummary;
  profile: ProfileInfo;
}

function tallyRoute(into: Tally, entry: NormalizedLogEntry): void {
  const routes = into.routes ?? {};
  into.routes = routes;
  const route = normalizeRoute(entry.path);
  const current = routes[route];
  if (!current && Object.keys(routes).length >= MAX_ROUTES_PER_WINDOW) return;
  const next: [number, number] = current ?? [0, 0];
  next[0] += 1;
  if (entry.status >= 500 && entry.status < 600) next[1] += 1;
  routes[route] = next;
}

/**
 * Classifies a batch against the profile as it stood before the batch, then lets the learner see it. Mutates `runtime`.
 * `onDecision` receives each entry's classification, in `entries` order.
 */
export function runFunnel(runtime: FunnelRuntime, entries: readonly NormalizedLogEntry[], code: CodeManifest | null, onDecision?: (index: number, decision: FunnelDecision) => void): FunnelBatch {
  const { profile, info } = chooseProfile(code, runtime.learner);
  const compiled = compileProfile(profile);
  const batch = emptyTally();
  for (const [index, entry] of entries.entries()) {
    const decision = classifyRequest(runtime.funnel, entry, compiled, FUNNEL_CONFIG);
    onDecision?.(index, decision);
    tally(batch, decision);
    const start = Math.floor(entry.timestamp / WINDOW_MS) * WINDOW_MS;
    let window = runtime.windows.find((w) => w.start === start);
    if (!window) {
      window = { start, tally: emptyTally() };
      runtime.windows.push(window);
    }
    tally(window.tally, decision);
    tallyRoute(window.tally, entry);
    if (decision.verdict !== "allow") {
      const ip = parseIp(entry.ip);
      const sample: ReviewSample = {
        at: entry.timestamp,
        method: entry.method,
        path: entry.path.slice(0, MAX_SAMPLE_PATH),
        status: entry.status,
        network: ip ? networkCidr(ip, ip.version === 4 ? DEFAULT_DETECTOR_CONFIG.ipv4PrefixBits : DEFAULT_DETECTOR_CONFIG.ipv6PrefixBits) : null,
        reason: decision.reason,
        // The package's ban detail names the client address; samples name the network only.
        detail: decision.reason === "ip-banned" ? "the client is inside an active ban" : decision.detail.slice(0, MAX_DETAIL),
      };
      if (decision.verdict === "review") runtime.review.push(sample);
      else runtime.blocked[blockedKey(decision)] = sample;
    }
  }
  for (const entry of entries) observeRequest(runtime.learner, entry, LEARNER_CONFIG);
  runtime.windows = runtime.windows.sort((a, b) => a.start - b.start).slice(-WINDOWS_KEPT);
  runtime.review = runtime.review.slice(-REVIEW_KEPT);
  runtime.profile = info;
  return { summary: summaryOf(batch), profile: info };
}

export interface InactiveRule {
  stage: 1 | 2 | 3;
  rule: string;
  why: string;
}

/** What the funnel cannot evaluate with this source and profile, so a zero in those counters is not read as "nothing happened". */
export function inactiveRules(provider: string, profile: ProfileInfo | null): InactiveRule[] {
  const out: InactiveRule[] = [];
  if (provider !== "vercel") out.push({ stage: 1, rule: "static signatures on the query string", why: "This source delivers the path without its query string; only the path and user agent signatures can match." });
  out.push({ stage: 3, rule: "unusual-content-type", why: "The log entries carry no request content type." });
  out.push({ stage: 3, rule: "unusual-body-size", why: "The log entries carry no request body size." });
  if (profile?.source === "code" && profile.coverage === "complete") out.push({ stage: 3, rule: "rare-route", why: "The profile comes from the code manifest, which lists every endpoint: a route outside it is flagged at floor 2 as unknown-endpoint, not sent to review." });
  return out;
}

/** What the alarm triggers can read from this source and profile; the rest are reported inactive. */
export function alarmCapabilities(provider: string, profile: ProfileInfo | null): SourceCapabilities {
  return {
    wafAction: provider === "vercel",
    query: provider === "vercel",
    // Log entries carry no content type or body size, so the only stage-3 reason a log can produce is rare-route,
    // which a complete code profile turns into unknown-endpoint.
    review: !(profile?.source === "code" && profile.coverage === "complete"),
  };
}

/** The funnel windows that are over by event time `before`, as the A5/A7 baseline. */
export function baselineWindows(runtime: FunnelRuntime, before: number): BaselineWindow[] {
  return runtime.windows
    .filter((w) => w.start + WINDOW_MS <= before)
    .map((w) => {
      const review = sum(w.tally.stage3);
      const base: BaselineWindow = { start: w.start, end: w.start + WINDOW_MS, total: w.tally.total, review };
      if (w.tally.routes) base.routes = Object.fromEntries(Object.entries(w.tally.routes).map(([route, [total, errors5xx]]) => [route, { total, errors5xx }]));
      return base;
    });
}

export function funnelView(provider: string, runtime: FunnelRuntime, limit: number) {
  const recent = emptyTally();
  for (const window of runtime.windows) merge(recent, window.tally);
  const first = runtime.windows[0];
  const last = runtime.windows[runtime.windows.length - 1];
  return {
    cumulative: summarizeFunnel(runtime.funnel),
    recent: { windowSeconds: WINDOW_MS / 1000, windows: runtime.windows.length, from: first ? first.start : null, to: last ? last.start + WINDOW_MS : null, ...summaryOf(recent) },
    windows: runtime.windows.map((window) => ({ start: window.start, end: window.start + WINDOW_MS, ...summaryOf(window.tally) })),
    profile: runtime.profile,
    inactive: inactiveRules(provider, runtime.profile),
    alarms: { inactive: staticInactive(alarmCapabilities(provider, runtime.profile)) },
    review: runtime.review.slice(-limit).reverse(),
  };
}
