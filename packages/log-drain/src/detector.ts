import { z } from "zod";
import { networkCidr, parseIp } from "./ip";
import type { Result } from "./result";
import type { NormalizedLogEntry } from "./vercel";

export type OriginKind = "country" | "cidr" | "user-agent";
export type FindingRule =
  | "new-origin"
  | "share-spike"
  | "error-concentration"
  | "sensitive-path-concentration";
export type SuggestedAction = "deny" | "challenge" | "log";

const ORIGIN_KINDS: readonly OriginKind[] = ["country", "cidr", "user-agent"];
const FINDING_RULES: readonly FindingRule[] = [
  "new-origin",
  "share-spike",
  "error-concentration",
  "sensitive-path-concentration",
];

export interface DetectorConfig {
  windowMs: number;
  /** Effective memory of the baseline: once this many windows are learned, older ones decay by 1 - 1/N per window. */
  baselineWindows: number;
  /** No finding is emitted for a dimension until the baseline has this many windows and requests. */
  minBaselineWindows: number;
  minBaselineRequests: number;
  maxKeysPerDimension: number;
  ipv4PrefixBits: number;
  ipv6PrefixBits: number;
  newOriginMinRequests: number;
  newOriginMinShare: number;
  shareSpikeMultiplier: number;
  shareSpikeMinDelta: number;
  shareSpikeMinRequests: number;
  errorMinCount: number;
  errorRatioThreshold: number;
  sensitiveMinCount: number;
  sensitiveRatioThreshold: number;
  /**
   * An origin's error / sensitive ratio must also exceed this multiple of the baseline ratio: the overall
   * one, or the origin's own if higher (an origin that always behaved this way is not an anomaly).
   */
  concentrationBaselineMultiplier: number;
  /** An origin with at least this baseline share is part of normal traffic: its proposals are downgraded to "log". */
  establishedOriginShare: number;
  /** Lowercase path prefixes. */
  sensitivePathPrefixes: readonly string[];
}

export const DEFAULT_DETECTOR_CONFIG: DetectorConfig = {
  windowMs: 5 * 60 * 1000,
  baselineWindows: 288,
  minBaselineWindows: 12,
  minBaselineRequests: 1000,
  maxKeysPerDimension: 2000,
  ipv4PrefixBits: 24,
  ipv6PrefixBits: 48,
  newOriginMinRequests: 100,
  newOriginMinShare: 0.05,
  shareSpikeMultiplier: 4,
  shareSpikeMinDelta: 0.1,
  shareSpikeMinRequests: 100,
  errorMinCount: 50,
  errorRatioThreshold: 0.6,
  sensitiveMinCount: 20,
  sensitiveRatioThreshold: 0.5,
  concentrationBaselineMultiplier: 3,
  establishedOriginShare: 0.2,
  sensitivePathPrefixes: [
    "/.env",
    "/.git",
    "/.aws",
    "/wp-login.php",
    "/wp-admin",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/cgi-bin",
    "/admin",
    "/login",
    "/api/auth",
  ],
};

interface Counts {
  requests: number;
  errors: number;
  sensitive: number;
}

interface OriginWindowCounts extends Counts {
  sensitiveByPrefix: Map<string, number>;
}

interface WindowDimension extends Counts {
  /** Requests whose key arrived after the dimension hit maxKeysPerDimension; counted in the totals only. */
  unattributed: number;
  keys: Map<string, OriginWindowCounts>;
}

interface BaselineDimension extends Counts {
  keys: Map<string, Counts>;
}

export interface DetectorState {
  windowStart: number | null;
  windowsLearned: number;
  droppedLate: number;
  window: Record<OriginKind, WindowDimension>;
  baseline: Record<OriginKind, BaselineDimension>;
}

export interface OriginStats {
  requests: number;
  total: number;
  share: number;
  errorRatio: number;
  sensitiveRatio: number;
}

export interface BaselineStats extends OriginStats {
  windows: number;
  overallErrorRatio: number;
  overallSensitiveRatio: number;
}

export interface ProposalEvidence {
  windowStart: number;
  windowEnd: number;
  observed: OriginStats;
  baseline: BaselineStats;
  sampleCount: number;
}

export interface RuleProposal {
  kind: OriginKind;
  /** Country: ISO alpha-2. CIDR: network/prefix. User agent: lowercase substring of the header ("" = absent). */
  value: string;
  suggestedAction: SuggestedAction;
  scope?: { routes?: string[]; methods?: string[] };
  evidence: ProposalEvidence;
  rationale: string;
}

export interface Finding {
  rule: FindingRule;
  kind: OriginKind;
  key: string;
  proposal: RuleProposal;
}

const MAX_FAMILY_LENGTH = 64;
const AUTOMATION_TOKEN = /[a-z0-9_.-]*(?:bot|crawler|spider|scan)[a-z0-9_.-]*/;
const BROWSER_TOKENS = ["headlesschrome", "edg", "opr", "firefox", "chrome", "safari"] as const;
// A rule on one of these would match ordinary visitors, so it is only ever proposed as "log".
const MAINSTREAM_BROWSER_FAMILIES: ReadonlySet<string> = new Set([
  "edg",
  "opr",
  "firefox",
  "chrome",
  "safari",
  "mozilla",
]);

// The family is taken from a header the client controls and ends up in a "contains" rule, so a client could
// pick one ("a", "win64", "gecko") that also matches every ordinary visitor.
const ORDINARY_BROWSER_USER_AGENTS = [
  "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 edg/131.0.0.0",
  "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 opr/116.0.0.0",
  "mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/18.1 safari/605.1.15",
  "mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0",
  "mozilla/5.0 (x11; ubuntu; linux x86_64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36",
  "mozilla/5.0 (iphone; cpu iphone os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.1 mobile/15e148 safari/604.1",
  "mozilla/5.0 (ipad; cpu os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) crios/131.0.0.0 mobile/15e148 safari/604.1",
  "mozilla/5.0 (linux; android 14; pixel 8; sm-s918b) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36 samsungbrowser/27.0",
  "mozilla/5.0 (android 14; mobile; rv:133.0) gecko/133.0 firefox/133.0 fxios/133.0",
] as const;
const MIN_BLOCKABLE_FAMILY_LENGTH = 4;

function matchesOrdinaryBrowsers(family: string): boolean {
  return (
    family.length < MIN_BLOCKABLE_FAMILY_LENGTH ||
    MAINSTREAM_BROWSER_FAMILIES.has(family) ||
    ORDINARY_BROWSER_USER_AGENTS.some((userAgent) => userAgent.includes(family))
  );
}

/** The result is always a lowercase substring of the header, so it can be used verbatim in a "contains" rule. */
export function userAgentFamily(userAgent: string | undefined): string {
  const lower = (userAgent ?? "").trim().toLowerCase();
  if (lower.length === 0) return "";
  if (!lower.startsWith("mozilla/")) {
    return (/^[^\s/;()]+/.exec(lower)?.[0] ?? lower).slice(0, MAX_FAMILY_LENGTH);
  }
  const automation = AUTOMATION_TOKEN.exec(lower)?.[0];
  if (automation !== undefined) return automation.slice(0, MAX_FAMILY_LENGTH);
  return BROWSER_TOKENS.find((token) => lower.includes(`${token}/`)) ?? "mozilla";
}

function emptyWindowDimension(): WindowDimension {
  return { requests: 0, errors: 0, sensitive: 0, unattributed: 0, keys: new Map() };
}

function emptyBaselineDimension(): BaselineDimension {
  return { requests: 0, errors: 0, sensitive: 0, keys: new Map() };
}

export function createDetectorState(): DetectorState {
  return {
    windowStart: null,
    windowsLearned: 0,
    droppedLate: 0,
    window: {
      country: emptyWindowDimension(),
      cidr: emptyWindowDimension(),
      "user-agent": emptyWindowDimension(),
    },
    baseline: {
      country: emptyBaselineDimension(),
      cidr: emptyBaselineDimension(),
      "user-agent": emptyBaselineDimension(),
    },
  };
}

function originKey(kind: OriginKind, entry: NormalizedLogEntry, config: DetectorConfig): string | undefined {
  if (kind === "country") return entry.country?.toUpperCase();
  if (kind === "user-agent") return userAgentFamily(entry.userAgent);
  const ip = parseIp(entry.ip);
  if (ip === undefined) return undefined;
  return networkCidr(ip, ip.version === 4 ? config.ipv4PrefixBits : config.ipv6PrefixBits);
}

function record(state: DetectorState, entry: NormalizedLogEntry, config: DetectorConfig): void {
  const isError = entry.status >= 400;
  const lowerPath = entry.path.toLowerCase();
  const sensitivePrefix = config.sensitivePathPrefixes.find((prefix) => lowerPath.startsWith(prefix));
  for (const kind of ORIGIN_KINDS) {
    const key = originKey(kind, entry, config);
    if (key === undefined) continue;
    const dimension = state.window[kind];
    dimension.requests += 1;
    if (isError) dimension.errors += 1;
    if (sensitivePrefix !== undefined) dimension.sensitive += 1;
    let counts = dimension.keys.get(key);
    if (counts === undefined) {
      if (dimension.keys.size >= config.maxKeysPerDimension) {
        dimension.unattributed += 1;
        continue;
      }
      counts = { requests: 0, errors: 0, sensitive: 0, sensitiveByPrefix: new Map() };
      dimension.keys.set(key, counts);
    }
    counts.requests += 1;
    if (isError) counts.errors += 1;
    if (sensitivePrefix !== undefined) {
      counts.sensitive += 1;
      counts.sensitiveByPrefix.set(sensitivePrefix, (counts.sensitiveByPrefix.get(sensitivePrefix) ?? 0) + 1);
    }
  }
}

function ratio(part: number, whole: number): number {
  return whole > 0 ? part / whole : 0;
}

function originStats(counts: Counts, total: number): OriginStats {
  return {
    requests: counts.requests,
    total,
    share: ratio(counts.requests, total),
    errorRatio: ratio(counts.errors, counts.requests),
    sensitiveRatio: ratio(counts.sensitive, counts.requests),
  };
}

function percent(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function describeOrigin(kind: OriginKind, key: string): string {
  if (kind === "country") return `country ${key}`;
  if (kind === "cidr") return `network ${key}`;
  return key === "" ? "requests without a user agent" : `user agent "${key}"`;
}

function rationaleFor(rule: FindingRule, kind: OriginKind, key: string, evidence: ProposalEvidence): string {
  const { observed, baseline } = evidence;
  const origin = describeOrigin(kind, key);
  const volume = `${observed.requests} of ${observed.total} requests (${percent(observed.share)})`;
  const period = `between ${new Date(evidence.windowStart).toISOString()} and ${new Date(evidence.windowEnd).toISOString()}`;
  if (rule === "new-origin") {
    return `${origin} was absent from the baseline of ${baseline.windows} windows and sent ${volume} ${period}.`;
  }
  if (rule === "share-spike") {
    return `${origin} sent ${volume} ${period}, against a baseline share of ${percent(baseline.share)} over ${baseline.windows} windows.`;
  }
  if (rule === "error-concentration") {
    return `${percent(observed.errorRatio)} of the ${observed.requests} requests from ${origin} ${period} returned 4xx/5xx, against a baseline error ratio of ${percent(baseline.overallErrorRatio)}.`;
  }
  return `${percent(observed.sensitiveRatio)} of the ${observed.requests} requests from ${origin} ${period} targeted sensitive paths, against a baseline ratio of ${percent(baseline.overallSensitiveRatio)}.`;
}

function suggestAction(
  rule: FindingRule,
  kind: OriginKind,
  key: string,
  baselineShare: number,
  config: DetectorConfig,
): SuggestedAction {
  if (baselineShare >= config.establishedOriginShare) return "log";
  if (kind === "user-agent" && matchesOrdinaryBrowsers(key)) return "log";
  // A country rule hits every visitor from that country, so it never starts as a hard block.
  if (kind === "country") return "challenge";
  return rule === "error-concentration" || rule === "sensitive-path-concentration" ? "deny" : "challenge";
}

function firedRules(
  observed: OriginStats,
  counts: Counts,
  baseline: BaselineStats,
  seenInBaseline: boolean,
  config: DetectorConfig,
): FindingRule[] {
  const fired: FindingRule[] = [];
  if (
    !seenInBaseline &&
    counts.requests >= config.newOriginMinRequests &&
    observed.share >= config.newOriginMinShare
  ) {
    fired.push("new-origin");
  }
  if (
    seenInBaseline &&
    counts.requests >= config.shareSpikeMinRequests &&
    observed.share >= config.shareSpikeMultiplier * baseline.share &&
    observed.share - baseline.share >= config.shareSpikeMinDelta
  ) {
    fired.push("share-spike");
  }
  if (
    counts.errors >= config.errorMinCount &&
    observed.errorRatio >= config.errorRatioThreshold &&
    observed.errorRatio >=
      config.concentrationBaselineMultiplier * Math.max(baseline.overallErrorRatio, baseline.errorRatio)
  ) {
    fired.push("error-concentration");
  }
  if (
    counts.sensitive >= config.sensitiveMinCount &&
    observed.sensitiveRatio >= config.sensitiveRatioThreshold &&
    observed.sensitiveRatio >=
      config.concentrationBaselineMultiplier *
        Math.max(baseline.overallSensitiveRatio, baseline.sensitiveRatio)
  ) {
    fired.push("sensitive-path-concentration");
  }
  return fired;
}

function evaluateDimension(
  state: DetectorState,
  kind: OriginKind,
  windowStart: number,
  config: DetectorConfig,
): Finding[] {
  const dimension = state.window[kind];
  const base = state.baseline[kind];
  if (state.windowsLearned < config.minBaselineWindows || base.requests < config.minBaselineRequests)
    return [];
  const findings: Finding[] = [];
  for (const [key, counts] of dimension.keys) {
    const baseCounts = base.keys.get(key);
    const observed = originStats(counts, dimension.requests);
    const baseline: BaselineStats = {
      ...originStats(baseCounts ?? { requests: 0, errors: 0, sensitive: 0 }, base.requests),
      windows: state.windowsLearned,
      overallErrorRatio: ratio(base.errors, base.requests),
      overallSensitiveRatio: ratio(base.sensitive, base.requests),
    };
    const evidence: ProposalEvidence = {
      windowStart,
      windowEnd: windowStart + config.windowMs,
      observed,
      baseline,
      sampleCount: counts.requests,
    };
    for (const rule of firedRules(observed, counts, baseline, baseCounts !== undefined, config)) {
      const proposal: RuleProposal = {
        kind,
        value: key,
        suggestedAction: suggestAction(rule, kind, key, baseline.share, config),
        evidence,
        rationale: rationaleFor(rule, kind, key, evidence),
      };
      if (rule === "sensitive-path-concentration") {
        const routes = [...counts.sensitiveByPrefix]
          .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
          .map(([prefix]) => prefix);
        proposal.scope = { routes };
      }
      findings.push({ rule, kind, key, proposal });
    }
  }
  return findings.sort(
    (a, b) =>
      FINDING_RULES.indexOf(a.rule) - FINDING_RULES.indexOf(b.rule) ||
      b.proposal.evidence.sampleCount - a.proposal.evidence.sampleCount ||
      a.key.localeCompare(b.key),
  );
}

const BASELINE_PRUNE_BELOW = 0.5;

function learnDimension(
  state: DetectorState,
  kind: OriginKind,
  flaggedKeys: ReadonlySet<string>,
  config: DetectorConfig,
): void {
  const dimension = state.window[kind];
  const base = state.baseline[kind];
  if (state.windowsLearned >= config.baselineWindows) {
    const keep = 1 - 1 / config.baselineWindows;
    base.requests *= keep;
    base.errors *= keep;
    base.sensitive *= keep;
    for (const [key, counts] of base.keys) {
      counts.requests *= keep;
      counts.errors *= keep;
      counts.sensitive *= keep;
      if (counts.requests < BASELINE_PRUNE_BELOW) base.keys.delete(key);
    }
  }
  base.requests += dimension.requests;
  base.errors += dimension.errors;
  base.sensitive += dimension.sensitive;
  for (const [key, counts] of dimension.keys) {
    // Learning a flagged origin would make the anomaly its own baseline and silence it one window later.
    if (flaggedKeys.has(key)) {
      base.requests -= counts.requests;
      base.errors -= counts.errors;
      base.sensitive -= counts.sensitive;
      continue;
    }
    const existing = base.keys.get(key);
    if (existing === undefined) {
      base.keys.set(key, { requests: counts.requests, errors: counts.errors, sensitive: counts.sensitive });
    } else {
      existing.requests += counts.requests;
      existing.errors += counts.errors;
      existing.sensitive += counts.sensitive;
    }
  }
  if (base.keys.size > config.maxKeysPerDimension) {
    const smallestFirst = [...base.keys].sort(
      (a, b) => a[1].requests - b[1].requests || a[0].localeCompare(b[0]),
    );
    for (const [key] of smallestFirst.slice(0, base.keys.size - config.maxKeysPerDimension))
      base.keys.delete(key);
  }
}

/** Evaluates and learns the open window, then leaves the state with no open window. Mutates `state`. */
export function closeWindow(
  state: DetectorState,
  config: DetectorConfig = DEFAULT_DETECTOR_CONFIG,
): Finding[] {
  const windowStart = state.windowStart;
  if (windowStart === null) return [];
  const findings: Finding[] = [];
  for (const kind of ORIGIN_KINDS) {
    const found = evaluateDimension(state, kind, windowStart, config);
    learnDimension(state, kind, new Set(found.map((finding) => finding.key)), config);
    state.window[kind] = emptyWindowDimension();
    findings.push(...found);
  }
  state.windowsLearned += 1;
  state.windowStart = null;
  return findings;
}

/**
 * Feeds entries in arrival order and returns the findings of every window that closed along the way.
 * Mutates `state`; the open window is only evaluated when a later entry arrives or `closeWindow` is called.
 */
export function ingestEntries(
  state: DetectorState,
  entries: readonly NormalizedLogEntry[],
  config: DetectorConfig = DEFAULT_DETECTOR_CONFIG,
): Finding[] {
  const findings: Finding[] = [];
  for (const entry of entries) {
    const start = Math.floor(entry.timestamp / config.windowMs) * config.windowMs;
    if (state.windowStart !== null && start > state.windowStart) findings.push(...closeWindow(state, config));
    if (state.windowStart === null) state.windowStart = start;
    // Drain batches interleave around a window boundary: one window of lateness is absorbed into the
    // open window, anything older would distort it.
    if (start < state.windowStart - config.windowMs) {
      state.droppedLate += 1;
      continue;
    }
    record(state, entry, config);
  }
  return findings;
}

const count = z.number().finite().nonnegative();
const countsShape = { requests: count, errors: count, sensitive: count };
const snapshotSchema = z.object({
  version: z.literal(1),
  windowStart: z.number().finite().nullable(),
  windowsLearned: z.number().int().nonnegative(),
  droppedLate: z.number().int().nonnegative(),
  window: z.array(
    z.object({
      kind: z.enum(["country", "cidr", "user-agent"]),
      ...countsShape,
      unattributed: count,
      keys: z.array(
        z.object({
          key: z.string(),
          ...countsShape,
          sensitiveByPrefix: z.array(z.tuple([z.string(), count])),
        }),
      ),
    }),
  ),
  baseline: z.array(
    z.object({
      kind: z.enum(["country", "cidr", "user-agent"]),
      ...countsShape,
      keys: z.array(z.object({ key: z.string(), ...countsShape })),
    }),
  ),
});

/** JSON-safe. Keys are stored as arrays, not object properties, because they come from request headers. */
export type DetectorSnapshot = z.infer<typeof snapshotSchema>;

export function snapshotDetectorState(state: DetectorState): DetectorSnapshot {
  return {
    version: 1,
    windowStart: state.windowStart,
    windowsLearned: state.windowsLearned,
    droppedLate: state.droppedLate,
    window: ORIGIN_KINDS.map((kind) => {
      const dimension = state.window[kind];
      return {
        kind,
        requests: dimension.requests,
        errors: dimension.errors,
        sensitive: dimension.sensitive,
        unattributed: dimension.unattributed,
        keys: [...dimension.keys].map(([key, counts]) => ({
          key,
          requests: counts.requests,
          errors: counts.errors,
          sensitive: counts.sensitive,
          sensitiveByPrefix: [...counts.sensitiveByPrefix],
        })),
      };
    }),
    baseline: ORIGIN_KINDS.map((kind) => {
      const dimension = state.baseline[kind];
      return {
        kind,
        requests: dimension.requests,
        errors: dimension.errors,
        sensitive: dimension.sensitive,
        keys: [...dimension.keys].map(([key, counts]) => ({ key, ...counts })),
      };
    }),
  };
}

export function restoreDetectorState(snapshot: unknown): Result<DetectorState, "invalid_snapshot"> {
  const parsed = snapshotSchema.safeParse(snapshot);
  if (!parsed.success) return { ok: false, error: "invalid_snapshot" };
  const state = createDetectorState();
  state.windowStart = parsed.data.windowStart;
  state.windowsLearned = parsed.data.windowsLearned;
  state.droppedLate = parsed.data.droppedLate;
  for (const dimension of parsed.data.window) {
    state.window[dimension.kind] = {
      requests: dimension.requests,
      errors: dimension.errors,
      sensitive: dimension.sensitive,
      unattributed: dimension.unattributed,
      keys: new Map(
        dimension.keys.map(({ key, sensitiveByPrefix, ...counts }) => [
          key,
          { ...counts, sensitiveByPrefix: new Map(sensitiveByPrefix) },
        ]),
      ),
    };
  }
  for (const dimension of parsed.data.baseline) {
    state.baseline[dimension.kind] = {
      requests: dimension.requests,
      errors: dimension.errors,
      sensitive: dimension.sensitive,
      keys: new Map(dimension.keys.map(({ key, ...counts }) => [key, counts])),
    };
  }
  return { ok: true, value: state };
}
