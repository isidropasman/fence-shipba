import { buildBaseline, discoverWorkflows, parseEvents, proposePolicies } from "@immune/behavioral-engine";
import { BehaviorProfileSchema } from "@immune/policy-schema";
import { expect, it } from "vitest";
import { generateDataset } from "../../../tests/fixtures/behavior/generate";
import { backtest } from "../src/index";

it("replays the proposed step-up policy on held-out labelled SaaS data", () => {
  const { events, labels, split } = generateDataset();
  const train = events.filter((e) => e.timestamp < split);
  const imported = parseEvents(
    events.filter((e) => e.timestamp >= split),
    "json",
  );
  expect(imported.quality.rejected).toHaveLength(0);
  const profile = BehaviorProfileSchema.parse(buildBaseline(train));
  const proposals = proposePolicies(discoverWorkflows(train), profile, train);
  const proposal = proposals.find((p) => p.action.type === "require-step-up-auth");
  expect(proposal).toBeDefined();
  const { title, category, scope, conditions, action, priority, onMissingContext } = proposal!;
  const result = backtest(
    {
      id: "step-up",
      revision: 1,
      mode: "shadow",
      title,
      category,
      scope,
      conditions,
      action,
      priority,
      onMissingContext,
    },
    imported.events,
    profile,
    labels,
  );
  expect(result.confirmedMaliciousMatches).toBeGreaterThan(0);
  expect(result.unknownMatches).toBe(0);
  expect(result.potentialInterventions).toBe(result.matchedEvents);
});
