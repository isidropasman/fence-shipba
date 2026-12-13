import { describe, expect, it } from "vitest";
import {
  BAN_RULE_ID,
  DEFAULT_FUNNEL_CONFIG,
  type FunnelDecision,
  classifyRequest,
  createFunnelState,
  restoreFunnelState,
  snapshotFunnelState,
  summarizeFunnel,
} from "../src/index";
import { buildProfile, compileProfile, createLearnerState, observeRequest } from "../src/profile";
import type { FunnelRequest } from "../src/request";
import { T0, request, shopTraffic } from "./fixtures";

const learner = createLearnerState();
for (const entry of shopTraffic()) observeRequest(learner, entry);
const profile = compileProfile(buildProfile(learner));
const config = { ...DEFAULT_FUNNEL_CONFIG, ban: { ...DEFAULT_FUNNEL_CONFIG.ban, maxFailures: 5 } };
const LATER = T0 + 3_600_000;

/** 200 ordinary requests, a scanner, a credential stuffer, and a handful of oddities. */
function mixedTraffic(): { entry: FunnelRequest; label: string }[] {
  const out: { entry: FunnelRequest; label: string }[] = [];
  for (let i = 0; i < 200; i++) {
    const ip = `190.0.${i % 40}.10`;
    const path = i % 4 === 0 ? "/" : i % 4 === 1 ? "/api/products" : `/api/products/${i}`;
    out.push({ entry: request({ ip, timestamp: LATER + i * 100, path }), label: "legit" });
  }
  const probes = ["/.env", "/.git/config", "/wp-login.php", "/backup.zip", "/old/admin", "/api/v2/users"];
  for (let i = 0; i < 30; i++) {
    out.push({
      entry: request({
        ip: "45.9.1.7",
        timestamp: LATER + 5000 + i * 10,
        path: probes[i % probes.length] ?? "/",
        status: 404,
      }),
      label: "scanner",
    });
  }
  for (let i = 0; i < 20; i++) {
    out.push({
      entry: request({
        ip: "45.9.2.8",
        timestamp: LATER + 8000 + i * 10,
        method: "POST",
        path: "/api/login",
        status: 401,
        contentType: "application/json",
        bodySize: 70,
      }),
      label: "stuffer",
    });
  }
  out.push({
    entry: request({ ip: "190.0.3.10", timestamp: LATER + 9000, path: "/api/export" }),
    label: "odd",
  });
  out.push({
    entry: request({ ip: "190.0.4.10", timestamp: LATER + 9100, method: "PATCH", path: "/api/products/4" }),
    label: "odd",
  });
  return out.sort((a, b) => a.entry.timestamp - b.entry.timestamp);
}

describe("funnel end to end", () => {
  const state = createFunnelState();
  const decisions: { label: string; decision: FunnelDecision }[] = mixedTraffic().map(({ entry, label }) => ({
    label,
    decision: classifyRequest(state, entry, profile, config),
  }));
  const summary = summarizeFunnel(state);
  const of = (label: string) => decisions.filter((item) => item.label === label).map((item) => item.decision);

  it("allows all ordinary traffic at stage 2", () => {
    expect(of("legit").every((decision) => decision.stage === 2 && decision.verdict === "allow")).toBe(true);
  });

  it("blocks the scanner by signature, then by 404, then by ban", () => {
    const scanner = of("scanner");
    expect(scanner.every((decision) => decision.verdict === "block")).toBe(true);
    expect(scanner[0]).toMatchObject({ stage: 1, ruleId: "probe.dotfile" });
    expect(scanner[3]).toMatchObject({ stage: 2, reason: "unknown-endpoint" });
    expect(scanner[4]?.banStarted).toEqual({ ip: "45.9.1.7", until: scanner[4]?.banStarted?.until });
    expect(scanner.slice(5).every((decision) => decision.ruleId === BAN_RULE_ID)).toBe(true);
  });

  it("lets the first failed logins through as expected, then bans the IP", () => {
    const stuffer = of("stuffer");
    expect(stuffer.slice(0, 5).every((decision) => decision.reason === "expected")).toBe(true);
    expect(stuffer[4]?.banStarted?.ip).toBe("45.9.2.8");
    expect(stuffer.slice(5).every((decision) => decision.reason === "ip-banned")).toBe(true);
  });

  it("leaves only the long tail for review", () => {
    expect(of("odd").map((decision) => decision.reason)).toEqual(["rare-route", "unexpected-method"]);
    expect(summary.stage3).toEqual({ review: 1, byReason: { "rare-route": 1 } });
    expect(summary.reviewRate).toBeCloseTo(1 / 252, 10);
  });

  it("accounts for every request exactly once", () => {
    expect(summary.total).toBe(252);
    expect(
      summary.stage1.blocked + summary.stage2.allowed + summary.stage2.flagged + summary.stage3.review,
    ).toBe(summary.total);
    expect(Object.values(summary.stage1.byRule).reduce((a, b) => a + b, 0)).toBe(summary.stage1.blocked);
    expect(summary.stage1.byRule[BAN_RULE_ID]).toBe(25 + 15);
    expect(summary.stage2.allowed).toBe(205);
  });

  it("is deterministic and resumes from a JSON snapshot", () => {
    const traffic = mixedTraffic();
    const first = createFunnelState();
    for (const { entry } of traffic.slice(0, 120)) classifyRequest(first, entry, profile, config);
    const restored = restoreFunnelState(JSON.parse(JSON.stringify(snapshotFunnelState(first))));
    if (!restored.ok) throw new Error("snapshot did not restore");
    const resumed = traffic
      .slice(120)
      .map(({ entry }) => classifyRequest(restored.value, entry, profile, config));
    expect(resumed).toEqual(decisions.slice(120).map((item) => item.decision));
    expect(summarizeFunnel(restored.value)).toEqual(summary);
    expect(restoreFunnelState({ version: 1, bans: "x" })).toEqual({ ok: false, error: "invalid_snapshot" });
  });

  it("reports zero review rate before anything is classified", () => {
    expect(summarizeFunnel(createFunnelState())).toMatchObject({ total: 0, reviewRate: 0 });
  });
});
