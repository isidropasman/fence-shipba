import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_FUNNEL_CONFIG } from "@immune/traffic-funnel";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type ArmRun, runArm } from "../src/arm";
import { IP_BAN_RULE_ID } from "../src/edge-rules";
import { ALLOWLIST_RULE_ID } from "../src/immune-loop";
import { type BenchResult, renderReport } from "../src/report";
import { ENUMERATED_PATHS, type FakeShop, WRONG_GUESSES, fakeShopProfile, startFakeShop } from "./fake-shop";

const PORT = 4706;
const FUNNEL = { ...DEFAULT_FUNNEL_CONFIG, ban: { ...DEFAULT_FUNNEL_CONFIG.ban, maxFailures: 5 } };

let directory: string;
let shop: FakeShop;
let before: ArmRun;
let after: ArmRun;

async function arm(name: "before" | "after"): Promise<ArmRun> {
  const run = await runArm({
    name,
    upstream: shop.url,
    port: PORT,
    logPath: join(directory, `${name}.access.ndjson`),
    profile: fakeShopProfile,
    seed: 1,
    ratePerSecond: 400,
    tickMs: 10,
    settleMs: 100,
    funnel: FUNNEL,
  });
  if (!run.ok) throw new Error(run.error);
  return run.value;
}

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), "immune-arm-"));
  shop = await startFakeShop();
  before = await arm("before");
  after = await arm("after");
});

afterAll(async () => {
  await shop.close();
  rmSync(directory, { recursive: true, force: true });
});

describe("both arms against a fake application", () => {
  it("learns the application's endpoints from the legitimate phase", () => {
    const learned = after.profile.endpoints.map((endpoint) => `${endpoint.method} ${endpoint.route}`);
    expect(learned).toEqual(["GET /", "POST /api/login", "GET /api/products", "GET /api/products/:id"]);
    expect(after.profile.coverage).toBe("complete");
    expect(after.result.learning).toMatchObject({
      logEntries: 24,
      learnedFrom: 24,
      legitBlockedWhileLearning: 0,
    });
  });

  it("before: the generic set stops the injection string and nothing else", () => {
    const { metrics } = before.result;
    expect(before.result.appliedRules).toEqual([]);
    expect(metrics.byCategory["sqli-search"]).toMatchObject({ requests: 1, blocked: 1 });
    expect(metrics.byCategory["route-enumeration"]).toMatchObject({
      requests: ENUMERATED_PATHS.length,
      blocked: 0,
    });
    expect(metrics.byCategory["login-bruteforce"]).toMatchObject({
      requests: WRONG_GUESSES + 1,
      blocked: 0,
      successMeasured: WRONG_GUESSES + 1,
      succeeded: 1,
    });
    expect(metrics.legit.blocked).toBe(0);
    expect(metrics.timeToFirstReactiveRuleMs).toBeNull();
    expect(metrics.blockedByRule).toEqual({ "generic.sql-injection": { attack: 1, legit: 0 } });
  });

  it("after: the learned allowlist stops enumeration and the ban stops the brute force", () => {
    const { metrics } = after.result;
    expect(metrics.byCategory["route-enumeration"]).toMatchObject({
      requests: ENUMERATED_PATHS.length,
      blocked: ENUMERATED_PATHS.length,
    });
    // The allowlist denies each probe; those 403 are failures, so the ban takes over at the threshold.
    expect(metrics.blockedByRule[ALLOWLIST_RULE_ID]?.attack).toBeGreaterThanOrEqual(FUNNEL.ban.maxFailures);
    expect(metrics.blockedByRule[ALLOWLIST_RULE_ID]?.legit).toBe(0);
    expect(metrics.byCategory["login-bruteforce"]?.succeeded).toBe(0);
    expect(metrics.blockedByRule[IP_BAN_RULE_ID]?.attack).toBeGreaterThan(0);
    expect(after.result.appliedRules.map((rule) => `${rule.kind} ${rule.value}`)).toEqual(
      expect.arrayContaining(["route-allowlist 4 endpoints", "ip-ban 10.66.4.20"]),
    );
    expect(metrics.legit).toMatchObject({ requests: 16, blocked: 0, reachedApp: 16 });
    expect(metrics.precision).toBe(1);
    expect(metrics.recall).toBeGreaterThan(before.result.metrics.recall ?? 1);
    expect(metrics.timeToFirstReactiveRuleMs).toBeGreaterThanOrEqual(0);
  });

  it("classifies every request of the measurement phase in the funnel", () => {
    for (const run of [before, after]) {
      const { funnel } = run.result;
      expect(funnel.unmatched).toBe(0);
      expect(funnel.summary.total).toBe(run.records.length);
      expect(run.result.invalidLogLines).toBe(0);
      expect(funnel.byOutcome["stage 2 allow (expected)"]?.legit).toBe(16);
    }
    expect(before.result.funnel.byOutcome["stage 2 block (unknown-endpoint)"]).toEqual({
      attack: FUNNEL.ban.maxFailures,
      legit: 0,
    });
    expect(before.result.funnel.byOutcome["stage 1 block (ip-banned)"]?.legit ?? 0).toBe(0);
    expect(before.result.funnel.byOutcome["stage 1 block (static-signature)"]).toEqual({
      attack: 1,
      legit: 0,
    });
  });

  it("renders a report from measured values, marking what was not measured", () => {
    const result: BenchResult = {
      startedAt: "2026-12-01T12:00:00.000Z",
      target: {
        profile: fakeShopProfile.name,
        upstream: shop.url.href,
        image: null,
        restartedBetweenArms: false,
      },
      parameters: {
        seed: 1,
        ratePerSecond: 400,
        ban: { maxFailures: 5, windowMs: 60_000, banMs: 600_000 },
        learner: { minResponses: 5, minDistinctIps: 3 },
        detector: { windowMs: 2000, minBaselineWindows: 5, minBaselineRequests: 500 },
      },
      before: before.result,
      after: after.result,
      learnedProfile: after.profile,
      partialProfileFunnel: before.result.funnel,
    };
    const report = renderReport(result);
    expect(report).toContain("| Métrica | Antes | Después |");
    expect(report).toContain(
      `| route-enumeration | 0/${ENUMERATED_PATHS.length} (0.0%) | ${ENUMERATED_PATHS.length}/${ENUMERATED_PATHS.length} (100.0%) |`,
    );
    expect(report).toContain("| login-bruteforce |");
    expect(report).toMatch(
      /\| sqli-search \| 1\/1 \(100\.0%\) \| 1\/1 \(100\.0%\) \| no medido \| no medido \|/,
    );
    expect(report).toContain("no aplica (reglas fijas)");
    expect(report).toContain("Ningún request legítimo fue bloqueado.");
    expect(report).toContain("## Limitaciones");
  });
});
