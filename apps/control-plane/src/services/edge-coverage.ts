import { BAN_RULE_ID, summarizeFunnel } from "@immune/traffic-funnel";
import { STATIC_SIGNATURES } from "@immune/traffic-funnel/signatures";
import type { CodeProposalRow } from "./code-inventory";
import { FUNNEL_CONFIG, type FunnelRuntime, type InactiveRule, inactiveRules, type ProfileInfo, type ReviewSample } from "./log-funnel";

/** The providers whose log is written behind whatever edge the application has in front of it. */
const BEHIND_EDGE: ReadonlySet<string> = new Set(["origin"]);
const RULES_PER_CLUSTER = 10;

export type EdgeExpectation = "edge-should-have-blocked" | "edge-cannot-know";
export type EdgeGapCategory = "signature" | "repeat-offender" | "method" | "route" | "anomaly";

interface CodeRuleRef {
  id: string;
  route: string;
  policyId: string | null;
  deniedMethods: string[];
  /** Null when a policy was drafted for the rule; otherwise why none could be. */
  notDeployable: string | null;
  edge: CodeProposalRow["edge"];
  stale: boolean;
  /** The floor 2 decision of the sample names this rule's route. */
  matchesSample: boolean;
}

export type EdgeGapRule =
  | { kind: "static-signature"; id: string; category: string; description: string; targets: readonly string[] }
  | { kind: "ban"; maxFailures: number; windowSeconds: number; banSeconds: number }
  | { kind: "code-inventory"; proposalKind: "method-allowlist" | "unlisted-route"; total: number; items: CodeRuleRef[] }
  | { kind: "none"; why: string };

export interface EdgeGapCluster {
  floor: 1 | 2 | 3;
  category: EdgeGapCategory;
  /** The funnel counter this cluster is: a signature id, the ban rule id, or a floor 2 / floor 3 reason. */
  key: string;
  count: number;
  expectation: EdgeExpectation;
  why: string;
  /** The last request seen in the cluster; null when none was kept (snapshots older than the sample store, or the review list rolled over). */
  sample: ReviewSample | null;
  rule: EdgeGapRule;
}

export interface EdgeGapTotals {
  /** Everything the source delivered, attack-shaped or not. */
  requests: number;
  misses: number;
  missRate: number;
  edgeShouldHaveBlocked: number;
  edgeCannotKnow: number;
  byFloor: { floor1Signatures: number; floor1RepeatOffenders: number; floor2MethodAndRoute: number; floor3Review: number };
}

export type EdgeCoverage =
  | { applicable: false; reason: string; totals: null; clusters: [] }
  | { applicable: true; assumption: string; totals: EdgeGapTotals; clusters: EdgeGapCluster[]; profile: ProfileInfo | null; inactive: InactiveRule[]; caveats: string[] };

const FLOOR2: Record<string, { category: EdgeGapCategory; proposalKind: "method-allowlist" | "unlisted-route"; why: string; missing: string }> = {
  "unexpected-method": {
    category: "method",
    proposalKind: "method-allowlist",
    why: "The method is valid HTTP; only this application's own routes say it is not served here. A generic edge rule set has no way to know that.",
    missing: "No method allowlist exists for this application: they are derived from a published code inventory.",
  },
  "unknown-endpoint": {
    category: "route",
    proposalKind: "unlisted-route",
    why: "The path matches no known attack signature; only this application's own route list says nothing is served there.",
    missing: "No unlisted-route rule exists for this application: they are only derived from a code inventory published with unlisted-route prefixes, and are not deployable to an edge today.",
  },
};

function codeRule(proposalKind: "method-allowlist" | "unlisted-route", rows: readonly CodeProposalRow[], sample: ReviewSample | null, missing: string): EdgeGapRule {
  const ofKind = rows.filter((r) => r.kind === proposalKind);
  if (ofKind.length === 0) return { kind: "none", why: missing };
  // The floor 2 detail of an unexpected method starts with the profile route, which is the manifest route the rule was derived from.
  const matches = (r: CodeProposalRow) => proposalKind === "method-allowlist" && sample !== null && sample.detail.startsWith(`${r.route} `);
  const items = ofKind
    .map((r) => ({ id: r.id, route: r.route, policyId: r.policyId, deniedMethods: r.deniedMethods, notDeployable: r.policyId === null ? r.reason : null, edge: r.edge, stale: r.staleSince !== null, matchesSample: matches(r) }))
    .sort((a, b) => Number(b.matchesSample) - Number(a.matchesSample))
    .slice(0, RULES_PER_CLUSTER);
  return { kind: "code-inventory", proposalKind, total: ofKind.length, items };
}

function lastReview(review: readonly ReviewSample[], reason: string): ReviewSample | null {
  for (let i = review.length - 1; i >= 0; i--) {
    const sample = review[i];
    if (sample && sample.reason === reason) return sample;
  }
  return null;
}

/**
 * What reached the application although it is attack-shaped. For a source written behind an external edge that is,
 * by construction, what the edge let through. `codeRules` are the application's code inventory proposals.
 */
export function edgeCoverage(provider: string, runtime: FunnelRuntime, codeRules: readonly CodeProposalRow[]): EdgeCoverage {
  if (!BEHIND_EDGE.has(provider)) {
    return { applicable: false, reason: `A ${provider} log source is not known to be written behind an external edge, so what it shows cannot be read as what an edge let through. Register an origin access log drain for the application behind the edge.`, totals: null, clusters: [] };
  }
  const summary = summarizeFunnel(runtime.funnel);
  const clusters: EdgeGapCluster[] = [];

  for (const [key, count] of Object.entries(summary.stage1.byRule)) {
    const sample = runtime.blocked[key] ?? null;
    if (key === BAN_RULE_ID) {
      const { maxFailures, windowMs, banMs } = FUNNEL_CONFIG.ban;
      clusters.push({ floor: 1, category: "repeat-offender", key, count, expectation: "edge-cannot-know", why: "Not a generic signature: the ban comes from this client's own failures against this application. An edge only stops it with a rate rule configured for this application.", sample, rule: { kind: "ban", maxFailures, windowSeconds: windowMs / 1000, banSeconds: banMs / 1000 } });
      continue;
    }
    const signature = STATIC_SIGNATURES.find((s) => s.id === key);
    clusters.push({
      floor: 1,
      category: "signature",
      key,
      count,
      expectation: "edge-should-have-blocked",
      why: "A static signature of a well-known attack, independent of the application: a generic edge rule set is expected to stop it.",
      sample,
      rule: signature ? { kind: "static-signature", id: signature.id, category: signature.category, description: signature.description, targets: signature.targets } : { kind: "none", why: "The signature that counted these requests is no longer in the signature list." },
    });
  }

  for (const [key, count] of Object.entries(summary.stage2.byReason)) {
    const known = FLOOR2[key];
    const sample = runtime.blocked[key] ?? null;
    clusters.push({
      floor: 2,
      category: known?.category ?? "route",
      key,
      count,
      expectation: "edge-cannot-know",
      why: known?.why ?? "Flagged against this application's own profile.",
      sample,
      rule: known ? codeRule(known.proposalKind, codeRules, sample, known.missing) : { kind: "none", why: "No rule is derived for this reason." },
    });
  }

  for (const [key, count] of Object.entries(summary.stage3.byReason)) {
    clusters.push({
      floor: 3,
      category: "anomaly",
      key,
      count,
      expectation: "edge-cannot-know",
      why: "Unusual for this application and matching no signature: there is no generic rule for it.",
      sample: lastReview(runtime.review, key),
      rule: { kind: "none", why: "The funnel only classifies floor 3: these requests wait for review and no rule is proposed from them." },
    });
  }

  const of = (pick: (c: EdgeGapCluster) => boolean) => clusters.filter(pick).reduce((n, c) => n + c.count, 0);
  const misses = of(() => true);
  const caveats: string[] = [];
  if (runtime.profile === null || runtime.profile.source === "learned") caveats.push("The application profile is learned from this same log: until a route has been seen often enough it counts at floor 3, so floor 3 includes ordinary traffic while the profile warms up. Publish a code inventory to classify against the code.");
  else if (runtime.profile.coverage === "partial") caveats.push("The code inventory scan was truncated: routes outside it count at floor 3 instead of floor 2.");

  return {
    applicable: true,
    assumption: "Read as edge misses because this drain is the application's own access log: it only holds requests that already passed whatever edge is in front of the application. Immune does not verify that an edge is there, nor which rules it runs.",
    totals: {
      requests: summary.total,
      misses,
      missRate: summary.total === 0 ? 0 : misses / summary.total,
      edgeShouldHaveBlocked: of((c) => c.expectation === "edge-should-have-blocked"),
      edgeCannotKnow: of((c) => c.expectation === "edge-cannot-know"),
      byFloor: { floor1Signatures: of((c) => c.category === "signature"), floor1RepeatOffenders: of((c) => c.category === "repeat-offender"), floor2MethodAndRoute: of((c) => c.floor === 2), floor3Review: of((c) => c.floor === 3) },
    },
    clusters: clusters.sort((a, b) => a.floor - b.floor || b.count - a.count || a.key.localeCompare(b.key)),
    profile: runtime.profile,
    inactive: inactiveRules(provider, runtime.profile),
    caveats,
  };
}
