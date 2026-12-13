import { validatePolicyStatic } from "@immune/policy-engine";
import { BehaviorProfileSchema, PolicyProposalSchema } from "@immune/policy-schema";
import { expect, it } from "vitest";
import {
  type ImportedEvent,
  buildBaseline,
  compareBaselines,
  detectDrift,
  discoverWorkflows,
  proposePolicies,
} from "../src/index";
import { createSessionRiskScorer } from "../src/runtime/index";

const noon = Date.UTC(2026, 0, 1, 12);
function event(action: string, time = 0, extra: Partial<ImportedEvent> = {}): ImportedEvent {
  return {
    method: "GET",
    tenantId: "t",
    applicationId: "a",
    timestamp: noon + time,
    requestId: action + time,
    sessionId: "test",
    normalizedRoute: `/${action}`,
    businessAction: action,
    role: "member",
    actorType: "human",
    sensitivity: "low",
    responseSize: 100,
    statusCode: 200,
    ...extra,
  };
}
const training = Array.from({ length: 100 }, (_, i) =>
  [
    event("login"),
    event("list", 1000),
    event("view", 2000, { resourceId: "1" }),
    event("export", 3000, { sensitivity: "high" }),
  ].map((e) => ({ ...e, sessionId: `s${i}`, requestId: i + e.requestId })),
).flat();
const profile = buildBaseline(training);
it("keeps concurrent operations unordered, counts outgoing edges and mines burst sequences", () => {
  const model = discoverWorkflows(
    training.map((e) => (e.businessAction === "view" ? { ...e, timestamp: noon + 1050 } : e)),
  );
  expect(model.edges).toHaveLength(4);
  expect(model.edges).toContainEqual({ source: "login", target: "view", count: 100, probability: 0.5 });
  expect(model.edges.some((x) => x.source === "list" && x.target === "view")).toBe(false);
  expect(model.entryPoints[0]?.id).toBe("login");
  expect(model.frequentSequences[0]?.count).toBe(100);
  expect(model.durationMs.median).toBe(3000);
  expect(model.variants[0]?.cohort).toBe("human:member");
  expect(model.sensitiveOperations).toEqual(["export"]);
});
it("fits robust statistics and normalized Laplace probabilities", () => {
  expect(BehaviorProfileSchema.safeParse(profile).success).toBe(true);
  expect(profile.application.eventsPerMinute).toEqual({ n: 100, median: 4, mad: 0, p95: 4, p99: 4 });
  expect(profile.application.transitions.login?.list).toBeCloseTo(101 / 104);
  expect(profile.application.transitions.login?.export).toBeCloseTo(1 / 104);
  expect(
    buildBaseline([event("a", 0, { responseSize: undefined })]).application.responseBytesPerSession.n,
  ).toBe(0);
});
it("skips anonymous sequences and respects all training exclusions", () => {
  expect(discoverWorkflows(training.map((e) => ({ ...e, sessionId: undefined }))).edges).toEqual([]);
  const p = buildBaseline(training, {
    incidentSessionIds: ["s0"],
    highRiskSessionIds: new Set(["s1"]),
    testSessionIds: ["s2"],
    lowQualityRequestIds: [training[12]!.requestId],
  });
  expect(p.application.sessions).toBe(97);
  expect(p.application.events).toBe(387);
});
it("distinguishes version and operation changes from unusual peaks", () => {
  const recent = Array.from({ length: 10 }, (_, i) => event("new", i * 200, { deploymentId: "v2" }));
  expect(compareBaselines(profile, buildBaseline(recent)).addedOperations).toEqual(["new"]);
  expect(detectDrift(profile, recent, ["v1"])).toMatchObject({
    newEndpoints: ["GET /new"],
    versionChanges: ["v2"],
  });
  expect(detectDrift(profile, recent).suspiciousShifts).toContain("application.eventsPerMinute");
  expect(detectDrift(profile, recent.slice(0, 1)).suspiciousShifts).toEqual([]);
});
it("uses LRU including reads and never caches anonymous requests", () => {
  const s = createSessionRiskScorer(profile, { maxSessions: 2 });
  for (const id of ["a", "b"]) s.observe(event("login", 0, { sessionId: id }));
  s.get("a");
  s.observe(event("login", 0, { sessionId: "c" }));
  s.observe(event("login", 0, { sessionId: undefined }));
  expect(s.size()).toBe(2);
  expect(s.get("b")).toBeUndefined();
  expect(s.get("a")).toBeDefined();
});
it("decays evidence, caps repeated novelty and resets after inactivity", () => {
  const s = createSessionRiskScorer(profile, { halfLifeMs: 1000 });
  for (let i = 0; i < 5; i++) expect(s.observe(event("new")).level).toBe("low");
  const r = s.observe(event("login", 1000));
  expect(r.score).toBe(7);
  expect(s.observe(event("login", 1900000)).score).toBe(0);
});
it("uses actor and role separately and reduces confidence for sparse history", () => {
  const p = buildBaseline([...training, event("sync", 0, { actorType: "service" })]);
  const s = createSessionRiskScorer(p);
  expect(s.observe(event("sync")).signals[0]?.code).toBe("role-deviation");
  expect(s.observe(event("sync", 0, { actorType: "service" })).baselineConfidence).toBeCloseTo(1 / 30);
  expect(s.observe(event("login", 0, { role: "new" })).baselineConfidence).toBeLessThan(1);
});
it("flags improbable transitions, sensitive peaks and unusual hours", () => {
  const s = createSessionRiskScorer(profile);
  s.observe(event("login"));
  const r = s.observe(event("export", 1000, { sensitivity: "high" }));
  expect(r.signals.map((x) => x.code)).toContain("rare-transition");
  expect(s.observe(event("export", 2000, { sensitivity: "critical" })).signals.map((x) => x.code)).toContain(
    "sensitive-count",
  );
  expect(s.observe(event("login", 3600000)).signals.map((x) => x.code)).toContain("unusual-hour");
});
it("combines independent evidence, escalating on an already elevated sensitive request", () => {
  const repeated = training.flatMap((e) =>
    e.businessAction === "view" ? [e, { ...e, timestamp: e.timestamp + 500 }] : [e],
  );
  const s = createSessionRiskScorer(buildBaseline(repeated));
  s.observe(event("login", 0));
  s.observe(event("list", 1000));
  for (let i = 0; i < 12; i++)
    s.observe(event("view", i * 500 + 2000, { resourceId: String(i), responseSize: 0 }));
  expect(s.get("test")?.level).toBe("elevated");
  const risk = s.observe(event("export", 8100, { sensitivity: "high" }));
  expect(risk.level).toBe("high");
  expect(risk.signals.map((x) => x.code)).toEqual(
    expect.arrayContaining(["velocity", "resource-diversity", "sensitive-escalation"]),
  );
});
it("isolates error and volume signals", () => {
  const s = createSessionRiskScorer(profile);
  for (let i = 0; i < 4; i++) s.observe(event("login", i, { statusCode: 500, responseSize: 50000 }));
  expect(s.get("test")?.signals.map((x) => x.code)).toEqual(
    expect.arrayContaining(["error-burst", "response-volume"]),
  );
});
it("produces evidence-backed, statically valid shadow proposals", () => {
  const events = [
    ...training,
    event("view", 100, { role: "viewer", resourceTenantId: "customer", appTenantId: "customer" }),
  ];
  const model = discoverWorkflows(events);
  const proposals = proposePolicies(model, profile, events);
  expect(proposals).toEqual(proposePolicies(model, profile, events));
  expect(proposals.map((p) => p.action.type)).toEqual(
    expect.arrayContaining(["rate-limit", "require-step-up-auth", "alert", "deny"]),
  );
  for (const p of proposals) {
    expect(PolicyProposalSchema.safeParse(p).success).toBe(true);
    expect(p.suggestedMode).toBe("shadow");
    expect(p.evidence[0]?.summary).toMatch(/\d/);
    expect(p.limitations.length).toBeGreaterThan(0);
    const { title, category, scope, conditions, action, priority, onMissingContext } = p;
    expect(
      validatePolicyStatic({
        id: "test",
        revision: 1,
        mode: "shadow",
        title,
        category,
        scope,
        conditions,
        action,
        priority,
        onMissingContext,
      }).ok,
    ).toBe(true);
  }
});
it("counts identity and operation hooks once per request", () => {
  const scorer = createSessionRiskScorer(profile);
  for (let i = 0; i < 7; i++) {
    const e = event("login", i, { requestId: String(i), responseSize: 0 });
    scorer.observe({ ...e, businessAction: undefined, statusCode: undefined });
    scorer.observe(e);
  }
  expect(scorer.get("test")?.score).toBe(0);
});
it("refuses service-only fallback for a new human role", () => {
  const service = buildBaseline(training.map((e) => ({ ...e, actorType: "service" })));
  expect(createSessionRiskScorer(service).observe(event("unknown")).baselineConfidence).toBe(0);
});
it("detects deployment and route changes behind an unchanged business operation", () => {
  const p = buildBaseline(training.map((e) => ({ ...e, deploymentId: "before" })));
  const drift = detectDrift(p, [event("view", 0, { deploymentId: "after", normalizedRoute: "/reports" })]);
  expect(drift.versionChanges).toEqual(["after"]);
  expect(drift.newEndpoints).toEqual(["GET /reports"]);
  expect(drift.addedOperations).toEqual([]);
});
it("recognizes a new route even when the response status was not logged", () => {
  const p = buildBaseline(training.map((e) => ({ ...e, businessAction: undefined })));
  const r = createSessionRiskScorer(p).observe(
    event("other", 0, { businessAction: undefined, statusCode: undefined, sensitivity: undefined }),
  );
  expect(r.signals[0]?.code).toBe("unseen-operation");
});
