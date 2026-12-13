import { buildBaseline } from "@immune/behavioral-engine";
import { expect, it } from "vitest";
import { generateDataset } from "../fixtures/behavior/generate";
import { measure } from "./evaluate";
it("uses a temporal holdout including novel legitimate sessions", () => {
  const r = measure();
  expect(r.train).toBeGreaterThan(20000);
  expect(r.novel).toBeGreaterThan(0);
  expect(r.scorer.detected / r.malicious).toBeGreaterThan(0.8);
  expect(r.scorer.falsePositives / r.legitimate).toBeLessThan(0.05);
  expect(r.scorer.novelFalsePositives / r.novel).toBeLessThan(0.05);
});
it("excludes incident traffic from every statistic, cohort and generated timestamp", () => {
  const { events, labels, split } = generateDataset();
  const train = events.filter((e) => e.timestamp < split);
  const poisoned = events.filter((e) => e.timestamp < split || labels.get(e.sessionId!) === "malicious");
  const ids = new Set([...labels].filter(([, v]) => v === "malicious").map(([k]) => k));
  const clean = buildBaseline(train);
  expect(buildBaseline(poisoned).application.events).toBeGreaterThan(clean.application.events);
  expect(buildBaseline(poisoned, { incidentSessionIds: ids })).toEqual(clean);
});
