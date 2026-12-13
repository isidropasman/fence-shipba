import type { FunnelDecision, FunnelSummary } from "@immune/traffic-funnel";
import type { AppliedRule } from "./immune-loop";
import type { RequestRecord, TrafficLabel } from "./traffic";

export interface GroupMetrics {
  requests: number;
  /** Denied by the edge. */
  blocked: number;
  /** Got a response that did not come from the edge denying it. */
  reachedApp: number;
  /** No response at all; counted in neither of the two above. */
  transportErrors: number;
  /** Requests whose outcome could be told from the response (blocked ones included, as failures). */
  successMeasured: number;
  succeeded: number;
}

export interface LabelSplit {
  attack: number;
  legit: number;
}

export interface FunnelByLabel {
  summary: FunnelSummary;
  /** Key: `stage N verdict (reason)`. */
  byOutcome: Record<string, LabelSplit>;
  /** Records without a matching access record, so without a funnel decision. */
  unmatched: number;
}

export interface ArmMetrics {
  attack: GroupMetrics;
  legit: GroupMetrics;
  byCategory: Record<string, GroupMetrics & { label: TrafficLabel }>;
  /** attack blocked / all blocked. null when nothing was blocked. */
  precision: number | null;
  /** attack blocked / attack requests. null without attack requests. */
  recall: number | null;
  /** legit blocked / legit requests. null without legit requests. */
  falsePositiveRate: number | null;
  /** From the first attack request to the first rule applied in reaction to traffic. null: no such rule. */
  timeToFirstReactiveRuleMs: number | null;
  blockedByRule: Record<string, LabelSplit>;
  /** Legit requests denied, by rule and normalized target, for explaining false positives. */
  legitBlockedSamples: { rule: string; method: string; path: string; count: number }[];
}

function emptyGroup(): GroupMetrics {
  return { requests: 0, blocked: 0, reachedApp: 0, transportErrors: 0, successMeasured: 0, succeeded: 0 };
}

function add(group: GroupMetrics, record: RequestRecord): void {
  group.requests += 1;
  if (record.transportError !== null) group.transportErrors += 1;
  else if (record.blockedByEdge) group.blocked += 1;
  else group.reachedApp += 1;
  if (record.succeeded !== null) {
    group.successMeasured += 1;
    if (record.succeeded) group.succeeded += 1;
  }
}

function ratio(part: number, whole: number): number | null {
  return whole === 0 ? null : part / whole;
}

export interface ArmInputs {
  records: readonly RequestRecord[];
  appliedRules: readonly AppliedRule[];
  /** Edge request id → rule that denied it. */
  deniedBy: ReadonlyMap<string, string>;
}

export function computeArmMetrics(inputs: ArmInputs): ArmMetrics {
  const attack = emptyGroup();
  const legit = emptyGroup();
  const byCategory: ArmMetrics["byCategory"] = {};
  const blockedByRule: Record<string, LabelSplit> = {};
  const legitBlocked = new Map<string, { rule: string; method: string; path: string; count: number }>();
  let firstAttackAt: number | null = null;

  for (const record of inputs.records) {
    add(record.label === "attack" ? attack : legit, record);
    const category = byCategory[record.category] ?? { ...emptyGroup(), label: record.label };
    byCategory[record.category] = category;
    add(category, record);
    if (record.label === "attack" && (firstAttackAt === null || record.sentAt < firstAttackAt)) {
      firstAttackAt = record.sentAt;
    }
    if (!record.blockedByEdge) continue;
    const rule =
      (record.edgeRequestId === null ? undefined : inputs.deniedBy.get(record.edgeRequestId)) ??
      "unattributed";
    const split = blockedByRule[rule] ?? { attack: 0, legit: 0 };
    blockedByRule[rule] = split;
    split[record.label] += 1;
    if (record.label === "legit") {
      const path = record.path.split("?")[0] ?? record.path;
      const key = `${rule} ${record.method} ${path}`;
      const sample = legitBlocked.get(key) ?? { rule, method: record.method, path, count: 0 };
      sample.count += 1;
      legitBlocked.set(key, sample);
    }
  }

  const reactive = inputs.appliedRules
    .filter((rule) => rule.kind !== "route-allowlist")
    .map((rule) => rule.appliedAt);
  const firstReactiveAt = reactive.length === 0 ? null : Math.min(...reactive);

  return {
    attack,
    legit,
    byCategory,
    precision: ratio(attack.blocked, attack.blocked + legit.blocked),
    recall: ratio(attack.blocked, attack.requests),
    falsePositiveRate: ratio(legit.blocked, legit.requests),
    timeToFirstReactiveRuleMs:
      firstAttackAt === null || firstReactiveAt === null ? null : firstReactiveAt - firstAttackAt,
    blockedByRule,
    legitBlockedSamples: [...legitBlocked.values()].sort(
      (a, b) => b.count - a.count || a.path.localeCompare(b.path),
    ),
  };
}

export function funnelByLabel(
  records: readonly RequestRecord[],
  decisions: ReadonlyMap<string, FunnelDecision>,
  summary: FunnelSummary,
): FunnelByLabel {
  const byOutcome: Record<string, LabelSplit> = {};
  let unmatched = 0;
  for (const record of records) {
    const decision = record.edgeRequestId === null ? undefined : decisions.get(record.edgeRequestId);
    if (decision === undefined) {
      unmatched += 1;
      continue;
    }
    const key = `stage ${decision.stage} ${decision.verdict} (${decision.reason})`;
    const split = byOutcome[key] ?? { attack: 0, legit: 0 };
    byOutcome[key] = split;
    split[record.label] += 1;
  }
  return { summary, byOutcome, unmatched };
}
