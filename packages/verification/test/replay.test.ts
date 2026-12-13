import { type ImportedEvent, buildBaseline } from "@immune/behavioral-engine";
import { BacktestReportSchema, type BundledPolicy } from "@immune/policy-schema";
import type { EnforcementRecord } from "@immune/shared-types";
import { expect, it } from "vitest";
import { backtest, summarizeShadow } from "../src/index";

const events: ImportedEvent[] = Array.from({ length: 4 }, (_, i) => ({
  method: "GET",
  normalizedRoute: "/invoices",
  timestamp: i * 1000,
  requestId: `r${i}`,
  tenantId: "org",
  applicationId: "a",
  userId: i < 3 ? "u" : "other",
  sessionId: i < 3 ? "s" : "other",
  businessAction: "export",
  role: "viewer",
  appTenantId: "t",
  resourceTenantId: i === 1 ? "other" : "t",
}));
const profile = buildBaseline(events);
const policy: BundledPolicy = {
  id: "p",
  revision: 1,
  mode: "shadow",
  scope: { operations: ["export"] },
  title: "Export",
  priority: 1,
  category: "behavioral",
  onMissingContext: "no-match",
  action: { type: "deny" },
};
it("counts unique impact and separates unknown and confirmed labels by request or session", () => {
  const r = backtest(policy, events, profile, { r0: "malicious", other: "legitimate" });
  expect(BacktestReportSchema.safeParse(r).success).toBe(true);
  expect(r).toMatchObject({
    eventsEvaluated: 4,
    matchedEvents: 4,
    potentialInterventions: 4,
    confirmedMaliciousMatches: 1,
    confirmedLegitimateMatches: 1,
    unknownMatches: 2,
    affectedUsers: 2,
    affectedSessions: 2,
  });
});
it("replays a sorted fixed window and shadow limit", () => {
  const r = backtest(
    { ...policy, action: { type: "rate-limit", rateLimit: { limit: 1, key: "session", windowSeconds: 60 } } },
    [...events].reverse(),
    profile,
  );
  expect(r).toMatchObject({ matchedEvents: 2, unknownMatches: 2, windowStart: 0, windowEnd: 3000 });
});
it("distinguishes missing from false and replays tenant scope", () => {
  const report = backtest(
    {
      ...policy,
      scope: { tenantIds: ["t"] },
      conditions: { field: "operation.resourceTenantId", operator: "not-equals", value: "t" },
    },
    [...events, { ...events[0]!, resourceTenantId: undefined }],
    profile,
  );
  expect(report).toMatchObject({ matchedEvents: 1, unknownMatches: 1, missingDataRate: 0.2 });
  expect(
    backtest(
      { ...policy, conditions: { field: "identity.authenticated", operator: "equals", value: false } },
      events,
      profile,
    ),
  ).toMatchObject({ matchedEvents: 0, missingDataRate: 1 });
});
it("replays scorer signals and leaves session context absent on anonymous events", () => {
  const fixture = events.map((e) => ({ ...e, businessAction: "unknown", role: "other" }));
  const p = buildBaseline(events, { minSessionsForConfidence: 1 });
  const report = backtest(
    { ...policy, scope: {}, conditions: { field: "session.riskScore", operator: "gt", value: 0 } },
    [...fixture, { ...fixture[0]!, sessionId: undefined }],
    p,
  );
  expect(report).toMatchObject({ matchedEvents: 4, missingDataRate: 0.2 });
});
it("reports invalid policy without simulating decisions", () => {
  const r = backtest({ ...policy, action: { type: "rate-limit" } }, events, profile);
  expect(r.eventsEvaluated).toBe(0);
  expect(r.limitations.join(" ")).toContain("rate-limit requires");
});
it("does not invent evaluations, labels or shadow rates", () => {
  const record: EnforcementRecord = {
    timestamp: 500,
    requestId: "r",
    hook: "operation",
    policyId: "p",
    policyRevision: 1,
    category: "behavioral",
    action: "deny",
    mode: "shadow",
    enforced: false,
    method: "GET",
    normalizedRoute: "/",
    sessionId: "s",
  };
  expect(summarizeShadow([record, { ...record, mode: "enforce" }])).toMatchObject({
    matches: 1,
    unknownMatches: 1,
    affectedSessions: 1,
    affectedUsers: 0,
    matchRate: undefined,
  });
  expect(summarizeShadow([record], 10).matchRate).toBe(0.1);
});
