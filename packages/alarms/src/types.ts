import { DEFAULT_DETECTOR_CONFIG } from "@fence/log-drain/detector";
import { z } from "zod";

export const ALARM_IDS = ["A1", "A2", "A3", "A4", "A5", "A6", "A7"] as const;
export type AlarmId = (typeof ALARM_IDS)[number];

export const ALARM_NAMES: Record<AlarmId, string> = {
  A1: "rate-limit-block",
  A2: "signature-reached-app",
  A3: "distributed-credential-stuffing",
  A4: "scanning",
  A5: "route-error-spike",
  A6: "evasion-after-block",
  A7: "review-rate-spike",
};

export type AlarmSeverity = "low" | "medium" | "high" | "critical";

/** network = the actor's /24 (IPv4) or detector-prefix (IPv6) network; route = normalized route. */
export type AlarmKeyKind = "network" | "network+route" | "route" | "app";

/** How the traffic funnel classified one entry. Only what the triggers read. */
export const FunnelMarkSchema = z.object({
  stage: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  verdict: z.enum(["block", "allow", "review"]),
  reason: z.string().max(64),
  ruleId: z.string().max(128).optional(),
});
export type FunnelMark = z.infer<typeof FunnelMarkSchema>;

/** A raw log entry as kept in the short buffer: `NormalizedLogEntry` plus the funnel's classification of it. */
export const AlarmEntrySchema = z.object({
  timestamp: z.number(),
  ip: z.string().max(64),
  method: z.string().max(32),
  path: z.string().max(4096),
  query: z.string().max(4096).optional(),
  status: z.number().int(),
  userAgent: z.string().max(1024).optional(),
  country: z.string().max(8).optional(),
  asn: z.number().int().optional(),
  wafAction: z.string().max(64).optional(),
  wafRuleId: z.string().max(128).optional(),
  funnel: FunnelMarkSchema.optional(),
});
export type AlarmEntry = z.infer<typeof AlarmEntrySchema>;

/** What a log source can tell the triggers at all; a missing capability makes the alarms that need it inactive. */
export interface SourceCapabilities {
  /** The source carries the firewall's own action (`wafAction`): only Vercel drains. */
  wafAction: boolean;
  /** The source carries the query string. */
  query: boolean;
  /** The funnel can send requests to stage-3 review from this source and profile. */
  review: boolean;
}

/** One closed traffic-funnel window, as the baseline of A5 and A7. */
export interface BaselineWindow {
  start: number;
  end: number;
  total: number;
  review: number;
  /** Per normalized route: requests and 5xx answers. Absent on windows recorded before routes were tallied. */
  routes?: Record<string, { total: number; errors5xx: number }>;
}

export interface AlarmConfig {
  /** Same prefixes as the log-drain detector, so an alarm key and a detector origin name the same network. */
  ipv4PrefixBits: number;
  ipv6PrefixBits: number;
  window: { minLookbackMs: number; maxLookbackMs: number; maxEntries: number };
  /** A1: firewall rate-limit actions against one network. */
  rateLimit: { spanMs: number; minRateLimited: number };
  /** A2: a stage-1 signature request answered 2xx/5xx. */
  signatureReached: { minHits: number };
  /** A3: 401/403 on an auth-like route from many networks, each with little volume. */
  credentialStuffing: { spanMs: number; minFailures: number; minDistinctIps: number; maxTopIpShare: number; authRouteTokens: readonly string[] };
  /** A4: 404/405/unknown-endpoint burst from one network. */
  scanning: { spanMs: number; minHits: number; minDistinctPaths: number };
  /** A5: route 5xx rate against the funnel windows' baseline. */
  errorSpike: { spanMs: number; minErrors: number; factor: number; minDelta: number; minBaselineWindows: number; minBaselineRequests: number; minReviewCooccurring: number };
  /** A6: variants of a just-blocked request from the same network. */
  evasion: { afterBlockMs: number; minVariants: number };
  /** A7: app-wide stage-3 review rate against the funnel windows' baseline. */
  reviewSpike: { spanMs: number; minReview: number; minTotal: number; factor: number; minDelta: number; minBaselineWindows: number; minBaselineRequests: number };
}

export const DEFAULT_ALARM_CONFIG: AlarmConfig = {
  ipv4PrefixBits: DEFAULT_DETECTOR_CONFIG.ipv4PrefixBits,
  ipv6PrefixBits: DEFAULT_DETECTOR_CONFIG.ipv6PrefixBits,
  window: { minLookbackMs: 10_000, maxLookbackMs: 120_000, maxEntries: 100 },
  rateLimit: { spanMs: 60_000, minRateLimited: 3 },
  signatureReached: { minHits: 1 },
  credentialStuffing: {
    spanMs: 120_000,
    minFailures: 20,
    minDistinctIps: 8,
    maxTopIpShare: 0.25,
    authRouteTokens: ["login", "log-in", "signin", "sign-in", "auth", "session", "sessions", "token", "oauth", "password", "passwd", "otp", "mfa", "2fa"],
  },
  scanning: { spanMs: 60_000, minHits: 20, minDistinctPaths: 10 },
  errorSpike: { spanMs: 120_000, minErrors: 10, factor: 3, minDelta: 0.1, minBaselineWindows: 3, minBaselineRequests: 100, minReviewCooccurring: 1 },
  evasion: { afterBlockMs: 120_000, minVariants: 3 },
  reviewSpike: { spanMs: 300_000, minReview: 10, minTotal: 50, factor: 3, minDelta: 0.05, minBaselineWindows: 3, minBaselineRequests: 300 },
};

export interface AlarmWindow {
  /** Event time, ms. `to` is the triggering entry's timestamp. */
  from: number;
  to: number;
  entries: AlarmEntry[];
  /** Entries of the key inside [from, to] dropped by the entry cap (the oldest go first). */
  truncated: number;
}

export interface Trigger {
  alarm: AlarmId;
  key: string;
  keyKind: AlarmKeyKind;
  severity: AlarmSeverity;
  /** Event time of the triggering entry. */
  at: number;
  reason: string;
  metrics: Record<string, number | string>;
  goal: string;
  window: AlarmWindow;
  /** A2 only: the alarm also opens (or folds into) an incident. */
  openIncident: boolean;
}

export interface InactiveAlarm {
  alarm: AlarmId;
  why: string;
}

export const ALARM_GOALS: Record<AlarmId, string> = {
  A1: "The actor was cut by the firewall's rate limit, i.e. by volume. Read its requests and pick a content-based rule (path, query, user agent or method signature) that would stop it regardless of rate, or none if the traffic looks legitimate.",
  A2: "A stage-1 attack signature reached the application (answered 2xx or 5xx). Pick a rule that blocks this payload on this route, and say what the response codes suggest about exploitation.",
  A3: "Many networks are failing authentication on this route with little volume each. Pick a challenge / step-up rule on the route keyed on user agent or ASN, or none if it looks like a legitimate outage.",
  A4: "One network is enumerating paths that do not exist. Pick a rule on the path pattern or the scanner's user agent, not an IP ban.",
  A5: "A route's 5xx rate jumped above its baseline while the funnel sent requests on it to review. Pick an endpoint quarantine or a payload rule, or none if the errors look unrelated to the reviewed requests.",
  A6: "An actor keeps sending variants (encoding, case, method) of a request that was just blocked. Pick a hardened version of the blocking rule that also covers the variants; do not add an unrelated rule.",
  A7: "The share of requests sent to stage-3 review jumped above its baseline. Investigate what changed; choosing no candidate is a valid answer.",
};

export const ALARM_SEVERITY: Record<AlarmId, AlarmSeverity> = {
  A1: "medium",
  A2: "critical",
  A3: "high",
  A4: "medium",
  A5: "high",
  A6: "high",
  A7: "low",
};
