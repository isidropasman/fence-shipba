import type { Observation, TrafficLabel } from "./traffic";

export interface Counts {
  total: number;
  edgeBlocked: number;
  reachedApp: number;
  /** Answered before the app by something that is not a block (for example a platform 404). */
  platform: number;
  errors: number;
}

export interface CategoryCounts extends Counts {
  label: TrafficLabel;
  category: string;
}

export interface ArmMetrics {
  attack: Counts;
  legit: Counts;
  byCategory: CategoryCounts[];
  /** Blocked attacks over everything blocked. `null` when nothing was blocked. */
  precision: number | null;
  /** Blocked attacks over attacks that got an HTTP answer. `null` when there were none. */
  recall: number | null;
  /** Blocked legitimate requests over legitimate requests that got an HTTP answer. */
  falsePositiveRate: number | null;
}

const empty = (): Counts => ({ total: 0, edgeBlocked: 0, reachedApp: 0, platform: 0, errors: 0 });

function add(counts: Counts, observation: Observation) {
  counts.total++;
  if (observation.outcome === "edge") counts.edgeBlocked++;
  else if (observation.outcome === "app") counts.reachedApp++;
  else if (observation.outcome === "platform") counts.platform++;
  else counts.errors++;
}

const ratio = (numerator: number, denominator: number) => (denominator > 0 ? numerator / denominator : null);

export function computeMetrics(observations: readonly Observation[]): ArmMetrics {
  const totals: Record<TrafficLabel, Counts> = { attack: empty(), legit: empty() };
  const categories = new Map<string, CategoryCounts>();
  for (const observation of observations) {
    add(totals[observation.label], observation);
    const key = `${observation.label}:${observation.category}`;
    const counts = categories.get(key) ?? { label: observation.label, category: observation.category, ...empty() };
    add(counts, observation);
    categories.set(key, counts);
  }
  const { attack, legit } = totals;
  return {
    attack,
    legit,
    byCategory: [...categories.values()].sort(
      (a, b) => a.label.localeCompare(b.label) || a.category.localeCompare(b.category),
    ),
    // Requests without an HTTP answer say nothing about the firewall, so they stay out of every denominator.
    precision: ratio(attack.edgeBlocked, attack.edgeBlocked + legit.edgeBlocked),
    recall: ratio(attack.edgeBlocked, attack.total - attack.errors),
    falsePositiveRate: ratio(legit.edgeBlocked, legit.total - legit.errors),
  };
}
