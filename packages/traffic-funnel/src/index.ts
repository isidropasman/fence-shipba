import { z } from "zod";
import {
  type BanConfig,
  type BanState,
  DEFAULT_BAN_CONFIG,
  bannedUntil,
  createBanState,
  isFailureStatus,
  recordFailure,
} from "./ban";
import { type CompiledProfile, resolveRoute } from "./profile";
import { type FunnelRequest, mediaType } from "./request";
import type { Result } from "./result";
import { STATIC_SIGNATURES, type StaticSignature, matchSignatures } from "./signatures";

export type FunnelStage = 1 | 2 | 3;
export type FunnelVerdict = "block" | "allow" | "review";
export type FunnelReason =
  | "ip-banned"
  | "static-signature"
  | "expected"
  | "unknown-endpoint"
  | "unexpected-method"
  | "rare-route"
  | "unusual-content-type"
  | "unusual-body-size";

export const BAN_RULE_ID = "ban.active";

export interface FunnelDecision {
  stage: FunnelStage;
  verdict: FunnelVerdict;
  reason: FunnelReason;
  /** What exactly was seen, for whoever reviews it. */
  detail: string;
  /** Stage 1 only: the signature id, or `BAN_RULE_ID`. */
  ruleId?: string;
  /** Set on the request whose failure completed the threshold; later requests from the IP are "ip-banned". */
  banStarted?: { ip: string; until: number };
}

export interface FunnelConfig {
  signatures: readonly StaticSignature[];
  ban: BanConfig;
  /** A signature match counts toward the ban like a 4xx response does. */
  signatureHitCountsAsFailure: boolean;
  /** A body is unusual above `maxBodySize * bodySizeFactor + bodySizeSlackBytes` for its endpoint. */
  bodySizeFactor: number;
  bodySizeSlackBytes: number;
}

export const DEFAULT_FUNNEL_CONFIG: FunnelConfig = {
  signatures: STATIC_SIGNATURES,
  ban: DEFAULT_BAN_CONFIG,
  signatureHitCountsAsFailure: true,
  bodySizeFactor: 4,
  bodySizeSlackBytes: 1024,
};

export interface FunnelSummary {
  total: number;
  stage1: { blocked: number; byRule: Record<string, number> };
  stage2: { allowed: number; flagged: number; byReason: Record<string, number> };
  stage3: { review: number; byReason: Record<string, number> };
  /** stage3.review / total; 0 when nothing was classified. */
  reviewRate: number;
}

interface FunnelCounters {
  total: number;
  stage1ByRule: Map<string, number>;
  stage2Allowed: number;
  stage2ByReason: Map<string, number>;
  stage3ByReason: Map<string, number>;
}

export interface FunnelState {
  ban: BanState;
  counters: FunnelCounters;
}

export function createFunnelState(): FunnelState {
  return {
    ban: createBanState(),
    counters: {
      total: 0,
      stage1ByRule: new Map(),
      stage2Allowed: 0,
      stage2ByReason: new Map(),
      stage3ByReason: new Map(),
    },
  };
}

function increment(map: Map<string, number>, key: string): void {
  map.set(key, (map.get(key) ?? 0) + 1);
}

function classifyAgainstProfile(
  request: FunnelRequest,
  profile: CompiledProfile,
  config: FunnelConfig,
): FunnelDecision {
  const method = request.method.toUpperCase();
  const route = resolveRoute(profile, request.path);
  const methods = profile.routes.get(route);
  if (methods === undefined) {
    if (profile.coverage === "complete") {
      return {
        stage: 2,
        verdict: "block",
        reason: "unknown-endpoint",
        detail: `${route} is not in the application profile`,
      };
    }
    if (request.status === 404 || profile.notFoundRoutes.has(route)) {
      return {
        stage: 2,
        verdict: "block",
        reason: "unknown-endpoint",
        detail: `${route} is not in the application profile and answers 404`,
      };
    }
    return {
      stage: 3,
      verdict: "review",
      reason: "rare-route",
      detail: `${method} ${route} was not seen often enough to be in the application profile`,
    };
  }

  const endpoint = methods.get(method);
  if (endpoint === undefined) {
    return {
      stage: 2,
      verdict: "block",
      reason: "unexpected-method",
      detail: `${route} is known for ${[...methods.keys()].sort().join(", ")}, not ${method}`,
    };
  }

  const media = mediaType(request.contentType);
  if (endpoint.contentTypes !== undefined && media !== undefined && !endpoint.contentTypes.includes(media)) {
    return {
      stage: 3,
      verdict: "review",
      reason: "unusual-content-type",
      detail: `${method} ${route} received ${media}; seen before: ${endpoint.contentTypes.join(", ") || "no body"}`,
    };
  }
  if (endpoint.maxBodySize !== undefined && request.bodySize !== undefined) {
    const limit = endpoint.maxBodySize * config.bodySizeFactor + config.bodySizeSlackBytes;
    if (request.bodySize > limit) {
      return {
        stage: 3,
        verdict: "review",
        reason: "unusual-body-size",
        detail: `${method} ${route} received ${request.bodySize} bytes; largest seen before: ${endpoint.maxBodySize}`,
      };
    }
  }
  return {
    stage: 2,
    verdict: "allow",
    reason: "expected",
    detail: `${method} ${route} is in the application profile`,
  };
}

// A timestamp outside what Date can represent (nanoseconds, say) must not turn a banned request into a throw.
function formatInstant(epochMs: number): string {
  const date = new Date(epochMs);
  return Number.isNaN(date.getTime()) ? `epoch ms ${epochMs}` : date.toISOString();
}

function decide(
  state: FunnelState,
  request: FunnelRequest,
  profile: CompiledProfile,
  config: FunnelConfig,
): FunnelDecision {
  const until = bannedUntil(state.ban, request.ip, request.timestamp);
  if (until !== undefined) {
    return {
      stage: 1,
      verdict: "block",
      reason: "ip-banned",
      detail: `${request.ip} is banned until ${formatInstant(until)}`,
      ruleId: BAN_RULE_ID,
    };
  }
  const hit = matchSignatures(request, config.signatures);
  const failed = isFailureStatus(request.status) || (hit !== undefined && config.signatureHitCountsAsFailure);
  const banEnd = failed ? recordFailure(state.ban, request.ip, request.timestamp, config.ban) : undefined;
  const decision: FunnelDecision =
    hit === undefined
      ? classifyAgainstProfile(request, profile, config)
      : {
          stage: 1,
          verdict: "block",
          reason: "static-signature",
          detail: `${hit.category} signature matched the ${hit.target}`,
          ruleId: hit.id,
        };
  if (banEnd !== undefined) decision.banStarted = { ip: request.ip, until: banEnd };
  return decision;
}

/**
 * Classifies one request and updates the ban counter and the funnel counters. Feed requests in time order.
 * Mutates `state`; `profile` is read only (rebuild and recompile it to pick up new learning).
 */
export function classifyRequest(
  state: FunnelState,
  request: FunnelRequest,
  profile: CompiledProfile,
  config: FunnelConfig = DEFAULT_FUNNEL_CONFIG,
): FunnelDecision {
  const decision = decide(state, request, profile, config);
  const counters = state.counters;
  counters.total += 1;
  if (decision.stage === 1) increment(counters.stage1ByRule, decision.ruleId ?? decision.reason);
  else if (decision.stage === 3) increment(counters.stage3ByReason, decision.reason);
  else if (decision.verdict === "allow") counters.stage2Allowed += 1;
  else increment(counters.stage2ByReason, decision.reason);
  return decision;
}

function sum(map: Map<string, number>): number {
  let total = 0;
  for (const value of map.values()) total += value;
  return total;
}

function sortedRecord(map: Map<string, number>): Record<string, number> {
  return Object.fromEntries([...map].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}

export function summarizeFunnel(state: FunnelState): FunnelSummary {
  const { counters } = state;
  const review = sum(counters.stage3ByReason);
  return {
    total: counters.total,
    stage1: { blocked: sum(counters.stage1ByRule), byRule: sortedRecord(counters.stage1ByRule) },
    stage2: {
      allowed: counters.stage2Allowed,
      flagged: sum(counters.stage2ByReason),
      byReason: sortedRecord(counters.stage2ByReason),
    },
    stage3: { review, byReason: sortedRecord(counters.stage3ByReason) },
    reviewRate: counters.total === 0 ? 0 : review / counters.total,
  };
}

const count = z.number().int().nonnegative();
const tally = z.array(z.tuple([z.string(), count]));
const funnelSnapshotSchema = z.object({
  version: z.literal(1),
  failures: z.array(z.tuple([z.string(), z.array(z.number().finite())])),
  bans: z.array(z.tuple([z.string(), z.number().finite()])),
  counters: z.object({
    total: count,
    stage1ByRule: tally,
    stage2Allowed: count,
    stage2ByReason: tally,
    stage3ByReason: tally,
  }),
});

/** JSON-safe. IPs are stored as array items, not object keys, because they come from request data. */
export type FunnelSnapshot = z.infer<typeof funnelSnapshotSchema>;

export function snapshotFunnelState(state: FunnelState): FunnelSnapshot {
  return {
    version: 1,
    failures: [...state.ban.failures].map(([ip, at]) => [ip, [...at]]),
    bans: [...state.ban.bans],
    counters: {
      total: state.counters.total,
      stage1ByRule: [...state.counters.stage1ByRule],
      stage2Allowed: state.counters.stage2Allowed,
      stage2ByReason: [...state.counters.stage2ByReason],
      stage3ByReason: [...state.counters.stage3ByReason],
    },
  };
}

export function restoreFunnelState(snapshot: unknown): Result<FunnelState, "invalid_snapshot"> {
  const parsed = funnelSnapshotSchema.safeParse(snapshot);
  if (!parsed.success) return { ok: false, error: "invalid_snapshot" };
  const { failures, bans, counters } = parsed.data;
  return {
    ok: true,
    value: {
      ban: { failures: new Map(failures), bans: new Map(bans) },
      counters: {
        total: counters.total,
        stage1ByRule: new Map(counters.stage1ByRule),
        stage2Allowed: counters.stage2Allowed,
        stage2ByReason: new Map(counters.stage2ByReason),
        stage3ByReason: new Map(counters.stage3ByReason),
      },
    },
  };
}
