import { expect, it } from "vitest";
import { computeMetrics } from "../src/metrics";
import type { Observation, Outcome, TrafficLabel } from "../src/traffic";

let index = 0;
const observe = (label: TrafficLabel, category: string, outcome: Outcome, times: number): Observation[] =>
  Array.from({ length: times }, () => ({
    index: index++,
    label,
    category,
    method: "GET",
    path: "/",
    status: outcome === "error" ? null : outcome === "edge" ? 403 : 200,
    outcome,
    mitigated: outcome === "edge" ? "deny" : null,
    ms: 1,
  }));

it("counts outcomes per label and category and derives the ratios from them", () => {
  const metrics = computeMetrics([
    ...observe("attack", "probe", "edge", 6),
    ...observe("attack", "probe", "app", 2),
    ...observe("attack", "probe", "platform", 1),
    ...observe("attack", "brute", "app", 3),
    ...observe("attack", "brute", "error", 2),
    ...observe("legit", "browse", "app", 17),
    ...observe("legit", "browse", "edge", 2),
    ...observe("legit", "browse", "error", 1),
  ]);
  expect(metrics.attack).toEqual({ total: 14, edgeBlocked: 6, reachedApp: 5, platform: 1, errors: 2 });
  expect(metrics.legit).toEqual({ total: 20, edgeBlocked: 2, reachedApp: 17, platform: 0, errors: 1 });
  expect(metrics.byCategory).toEqual([
    { label: "attack", category: "brute", total: 5, edgeBlocked: 0, reachedApp: 3, platform: 0, errors: 2 },
    { label: "attack", category: "probe", total: 9, edgeBlocked: 6, reachedApp: 2, platform: 1, errors: 0 },
    { label: "legit", category: "browse", total: 20, edgeBlocked: 2, reachedApp: 17, platform: 0, errors: 1 },
  ]);
  expect(metrics.precision).toBeCloseTo(6 / 8);
  expect(metrics.recall).toBeCloseTo(6 / 12);
  expect(metrics.falsePositiveRate).toBeCloseTo(2 / 19);
});

it("reports a ratio as unknown instead of zero when it has no denominator", () => {
  const nothingBlocked = computeMetrics([...observe("attack", "probe", "app", 4), ...observe("legit", "browse", "app", 4)]);
  expect(nothingBlocked.precision).toBeNull();
  expect(nothingBlocked.recall).toBe(0);
  expect(nothingBlocked.falsePositiveRate).toBe(0);
  const noAnswers = computeMetrics(observe("attack", "probe", "error", 3));
  expect(noAnswers.recall).toBeNull();
  expect(noAnswers.falsePositiveRate).toBeNull();
});
