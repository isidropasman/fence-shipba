import type { FunnelDecision, FunnelSummary } from "@immune/traffic-funnel";
import { describe, expect, it } from "vitest";
import type { AppliedRule } from "../src/immune-loop";
import { computeArmMetrics, funnelByLabel } from "../src/metrics";
import type { RequestRecord } from "../src/traffic";

const T0 = Date.UTC(2026, 11, 1, 12, 0, 0);
let seq = 0;

function record(overrides: Partial<RequestRecord>): RequestRecord {
  seq += 1;
  return {
    seq,
    sessionId: "s",
    label: "legit",
    category: "shopper",
    ip: "10.20.0.5",
    method: "GET",
    path: "/",
    sentAt: T0,
    status: 200,
    blockedByEdge: false,
    edgeRequestId: `req-${seq}`,
    succeeded: null,
    transportError: null,
    ...overrides,
  };
}

const blocked = (overrides: Partial<RequestRecord>): RequestRecord =>
  record({ status: 403, blockedByEdge: true, ...overrides });

const SUMMARY: FunnelSummary = {
  total: 0,
  stage1: { blocked: 0, byRule: {} },
  stage2: { allowed: 0, flagged: 0, byReason: {} },
  stage3: { review: 0, byReason: {} },
  reviewRate: 0,
};

describe("computeArmMetrics", () => {
  it("counts blocked and reached per label and per category", () => {
    const records = [
      record({}),
      record({}),
      blocked({ edgeRequestId: "fp", method: "GET", path: "/ftp/legal.md?x=1" }),
      blocked({ label: "attack", category: "sqli-search", edgeRequestId: "a1", sentAt: T0 + 100 }),
      record({ label: "attack", category: "sqli-search", sentAt: T0 + 200 }),
      record({ label: "attack", category: "login-bruteforce", sentAt: T0 + 300, succeeded: true }),
      blocked({ label: "attack", category: "login-bruteforce", edgeRequestId: "a2", succeeded: false }),
      record({ label: "attack", category: "login-bruteforce", status: 0, transportError: "timeout" }),
    ];
    const metrics = computeArmMetrics({
      records,
      appliedRules: [],
      deniedBy: new Map([
        ["fp", "immune.route-allowlist"],
        ["a1", "generic.sql-injection"],
      ]),
    });

    expect(metrics.attack).toEqual({
      requests: 5,
      blocked: 2,
      reachedApp: 2,
      transportErrors: 1,
      successMeasured: 2,
      succeeded: 1,
    });
    expect(metrics.legit).toMatchObject({ requests: 3, blocked: 1, reachedApp: 2 });
    expect(metrics.byCategory["sqli-search"]).toMatchObject({ label: "attack", requests: 2, blocked: 1 });
    expect(metrics.byCategory["login-bruteforce"]).toMatchObject({ requests: 3, blocked: 1, succeeded: 1 });
    expect(metrics.recall).toBeCloseTo(2 / 5);
    expect(metrics.precision).toBeCloseTo(2 / 3);
    expect(metrics.falsePositiveRate).toBeCloseTo(1 / 3);
    expect(metrics.blockedByRule).toEqual({
      "immune.route-allowlist": { attack: 0, legit: 1 },
      "generic.sql-injection": { attack: 1, legit: 0 },
      unattributed: { attack: 1, legit: 0 },
    });
    expect(metrics.legitBlockedSamples).toEqual([
      { rule: "immune.route-allowlist", method: "GET", path: "/ftp/legal.md", count: 1 },
    ]);
  });

  it("reports ratios as not measured instead of inventing a zero", () => {
    const metrics = computeArmMetrics({ records: [], appliedRules: [], deniedBy: new Map() });
    expect(metrics.precision).toBeNull();
    expect(metrics.recall).toBeNull();
    expect(metrics.falsePositiveRate).toBeNull();
    expect(metrics.timeToFirstReactiveRuleMs).toBeNull();

    const nothingBlocked = computeArmMetrics({
      records: [record({ label: "attack", category: "x" })],
      appliedRules: [],
      deniedBy: new Map(),
    });
    expect(nothingBlocked.precision).toBeNull();
    expect(nothingBlocked.recall).toBe(0);
  });

  it("measures from the first attack request to the first rule derived from traffic", () => {
    const rules: AppliedRule[] = [
      { kind: "route-allowlist", value: "4 endpoints", appliedAt: T0 - 5000, evidence: "" },
      { kind: "cidr-deny", value: "10.66.5.0/24", appliedAt: T0 + 2500, evidence: "" },
      { kind: "ip-ban", value: "10.66.4.20", appliedAt: T0 + 900, evidence: "" },
    ];
    const records = [
      record({ sentAt: T0 - 100 }),
      record({ label: "attack", category: "x", sentAt: T0 + 400 }),
      record({ label: "attack", category: "x", sentAt: T0 + 150 }),
    ];
    expect(
      computeArmMetrics({ records, appliedRules: rules, deniedBy: new Map() }).timeToFirstReactiveRuleMs,
    ).toBe(750);
    expect(
      computeArmMetrics({ records, appliedRules: rules.slice(0, 1), deniedBy: new Map() })
        .timeToFirstReactiveRuleMs,
    ).toBeNull();
  });
});

describe("funnelByLabel", () => {
  it("joins generator records to funnel decisions by edge request id", () => {
    const decisions = new Map<string, FunnelDecision>([
      ["l1", { stage: 2, verdict: "allow", reason: "expected", detail: "" }],
      [
        "a1",
        { stage: 1, verdict: "block", reason: "static-signature", detail: "", ruleId: "sqli.tautology" },
      ],
      ["a2", { stage: 3, verdict: "review", reason: "rare-route", detail: "" }],
      ["l2", { stage: 3, verdict: "review", reason: "rare-route", detail: "" }],
    ]);
    const records = [
      record({ edgeRequestId: "l1" }),
      record({ edgeRequestId: "l2" }),
      record({ label: "attack", category: "x", edgeRequestId: "a1" }),
      record({ label: "attack", category: "x", edgeRequestId: "a2" }),
      record({ label: "attack", category: "x", edgeRequestId: null, status: 0, transportError: "timeout" }),
      record({ edgeRequestId: "not-in-the-log" }),
    ];
    expect(funnelByLabel(records, decisions, SUMMARY)).toEqual({
      summary: SUMMARY,
      byOutcome: {
        "stage 2 allow (expected)": { attack: 0, legit: 1 },
        "stage 3 review (rare-route)": { attack: 1, legit: 1 },
        "stage 1 block (static-signature)": { attack: 1, legit: 0 },
      },
      unmatched: 2,
    });
  });
});
