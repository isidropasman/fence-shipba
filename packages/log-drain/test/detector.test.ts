import { describe, expect, it } from "vitest";
import {
  DEFAULT_DETECTOR_CONFIG,
  type DetectorState,
  type Finding,
  closeWindow,
  createDetectorState,
  ingestEntries,
  restoreDetectorState,
  snapshotDetectorState,
  userAgentFamily,
} from "../src/detector";
import type { NormalizedLogEntry } from "../src/vercel";
import { CHROME, T0, WINDOW_MS, entry, normalWindow } from "./fixtures";

const BASELINE_WINDOWS = 14;

function warmState(): DetectorState {
  const state = createDetectorState();
  for (let w = 0; w < BASELINE_WINDOWS; w++) {
    expect(ingestEntries(state, normalWindow(w))).toEqual([]);
  }
  expect(closeWindow(state)).toEqual([]);
  return state;
}

function runWindow(state: DetectorState, entries: NormalizedLogEntry[]): Finding[] {
  return [...ingestEntries(state, entries), ...closeWindow(state)];
}

function burst(
  windowIndex: number,
  count: number,
  overrides: Partial<NormalizedLogEntry>,
): NormalizedLogEntry[] {
  return Array.from({ length: count }, (_, i) =>
    entry(windowIndex, i, {
      ip: `45.5.5.${(i % 250) + 1}`,
      country: "BR",
      userAgent: "python-requests/2.31.0",
      ...overrides,
    }),
  );
}

describe("userAgentFamily", () => {
  it("returns a lowercase substring of the header", () => {
    const cases: [string | undefined, string][] = [
      [CHROME, "chrome"],
      ["Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "firefox"],
      [
        "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
        "safari",
      ],
      [
        "Mozilla/5.0 (X11) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0 Safari/537.36",
        "headlesschrome",
      ],
      ["Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "googlebot"],
      ["python-requests/2.31.0", "python-requests"],
      ["curl/8.4.0", "curl"],
      ["Go-http-client/1.1", "go-http-client"],
      ["", ""],
      [undefined, ""],
    ];
    for (const [header, family] of cases) {
      expect(userAgentFamily(header)).toBe(family);
      expect((header ?? "").toLowerCase()).toContain(family);
    }
  });
});

describe("origin detector", () => {
  it("emits nothing while the baseline is stable", () => {
    const state = warmState();
    for (let w = BASELINE_WINDOWS; w < BASELINE_WINDOWS + 30; w++) {
      expect(runWindow(state, normalWindow(w))).toEqual([]);
    }
    expect(state.windowsLearned).toBe(BASELINE_WINDOWS + 30);
  });

  it("emits nothing before the baseline is warm, whatever the traffic", () => {
    const state = createDetectorState();
    for (let w = 0; w < DEFAULT_DETECTOR_CONFIG.minBaselineWindows - 1; w++)
      ingestEntries(state, normalWindow(w));
    const w = DEFAULT_DETECTOR_CONFIG.minBaselineWindows - 1;
    expect(runWindow(state, [...normalWindow(w), ...burst(w, 500, {})])).toEqual([]);
  });

  it("flags a never-seen country, network and user agent with evidence from the window", () => {
    const state = warmState();
    const w = BASELINE_WINDOWS;
    const findings = runWindow(state, [...normalWindow(w), ...burst(w, 200, {})]);

    expect(findings.map((f) => [f.rule, f.kind, f.key, f.proposal.suggestedAction])).toEqual([
      ["new-origin", "country", "BR", "challenge"],
      ["new-origin", "cidr", "45.5.5.0/24", "challenge"],
      ["new-origin", "user-agent", "python-requests", "challenge"],
    ]);
    const country = findings[0]?.proposal;
    expect(country).toMatchObject({ kind: "country", value: "BR" });
    expect(country?.evidence).toEqual({
      windowStart: T0 + w * WINDOW_MS,
      windowEnd: T0 + (w + 1) * WINDOW_MS,
      observed: { requests: 200, total: 500, share: 0.4, errorRatio: 0, sensitiveRatio: 0 },
      baseline: {
        requests: 0,
        total: BASELINE_WINDOWS * 300,
        share: 0,
        errorRatio: 0,
        sensitiveRatio: 0,
        windows: BASELINE_WINDOWS,
        overallErrorRatio: (BASELINE_WINDOWS * 6) / (BASELINE_WINDOWS * 300),
        overallSensitiveRatio: (BASELINE_WINDOWS * 30) / (BASELINE_WINDOWS * 300),
      },
      sampleCount: 200,
    });
    expect(country?.rationale).toContain("200 of 500 requests (40.0%)");
  });

  it("does not flag a small burst under the request floor", () => {
    const state = warmState();
    const w = BASELINE_WINDOWS;
    const small = DEFAULT_DETECTOR_CONFIG.newOriginMinRequests - 1;
    expect(runWindow(state, [...normalWindow(w), ...burst(w, small, {})])).toEqual([]);
  });

  it("does not flag a burst that clears the floor but is a marginal share of a busy window", () => {
    const state = createDetectorState();
    const busy = (w: number) => Array.from({ length: 10 }, () => normalWindow(w)).flat();
    for (let w = 0; w < BASELINE_WINDOWS; w++) ingestEntries(state, busy(w));
    closeWindow(state);
    expect(runWindow(state, [...busy(BASELINE_WINDOWS), ...burst(BASELINE_WINDOWS, 120, {})])).toEqual([]);
  });

  it("keeps flagging a sustained anomaly instead of learning it", () => {
    const state = warmState();
    for (let w = BASELINE_WINDOWS; w < BASELINE_WINDOWS + 5; w++) {
      const findings = runWindow(state, [...normalWindow(w), ...burst(w, 200, {})]);
      expect(findings.filter((f) => f.kind === "country").map((f) => f.key)).toEqual(["BR"]);
    }
    expect(state.baseline.country.keys.has("BR")).toBe(false);
  });

  it("flags a known origin whose share jumps", () => {
    const state = warmState();
    const w = BASELINE_WINDOWS;
    const uy = Array.from({ length: 300 }, (_, i) =>
      entry(w, i, { ip: `200.40.1.${(i % 9) + 1}`, country: "UY" }),
    );
    const findings = runWindow(state, [...normalWindow(w), ...uy]);
    const spike = findings.find((f) => f.kind === "country");
    expect(spike).toMatchObject({ rule: "share-spike", key: "UY" });
    expect(spike?.proposal.suggestedAction).toBe("challenge");
    expect(spike?.proposal.evidence.observed).toMatchObject({ requests: 309, total: 600 });
    expect(spike?.proposal.evidence.baseline.share).toBeCloseTo(0.03, 10);
    expect(findings.some((f) => f.key === "AR")).toBe(false);
  });

  it("flags error and sensitive-path concentration from one network and scopes the proposal", () => {
    const state = warmState();
    const w = BASELINE_WINDOWS;
    const scan = Array.from({ length: 80 }, (_, i) =>
      entry(w, i, {
        ip: `190.0.200.${i + 1}`,
        path: i < 60 ? "/wp-login.php" : "/.env",
        status: 404,
      }),
    );
    const findings = runWindow(state, [...normalWindow(w), ...scan]);
    expect(findings.map((f) => [f.rule, f.kind, f.key, f.proposal.suggestedAction])).toEqual([
      ["error-concentration", "cidr", "190.0.200.0/24", "deny"],
      ["sensitive-path-concentration", "cidr", "190.0.200.0/24", "deny"],
    ]);
    expect(findings[1]?.proposal.scope).toEqual({ routes: ["/wp-login.php", "/.env"] });
    expect(findings[0]?.proposal.scope).toBeUndefined();
    expect(findings[0]?.proposal.evidence.observed).toMatchObject({ requests: 80, errorRatio: 1 });
  });

  it("never proposes a block on a user-agent family that also matches ordinary browsers", () => {
    const actions = (userAgent: string) => {
      const state = warmState();
      const w = BASELINE_WINDOWS;
      const scan = Array.from({ length: 80 }, (_, i) =>
        entry(w, i, { ip: `190.0.200.${i + 1}`, userAgent, path: "/.env", status: 404 }),
      );
      return runWindow(state, [...normalWindow(w), ...scan])
        .filter((f) => f.kind === "user-agent")
        .map((f) => f.proposal.suggestedAction);
    };
    for (const chosen of ["a", "win64", "gecko", "like", "applewebkit/1.0"]) {
      const result = actions(chosen);
      expect(result.length).toBeGreaterThan(0);
      expect(new Set(result)).toEqual(new Set(["log"]));
    }
    expect(new Set(actions("sqlmap/1.8"))).toEqual(new Set(["deny"]));
  });

  it("downgrades proposals on established origins and mainstream browsers to log", () => {
    const state = warmState();
    const w = BASELINE_WINDOWS;
    const outage = normalWindow(w).map((e) => ({ ...e, status: 503 }));
    const findings = runWindow(state, outage);
    const ar = findings.find((f) => f.kind === "country" && f.key === "AR");
    expect(ar).toMatchObject({ rule: "error-concentration" });
    expect(ar?.proposal.suggestedAction).toBe("log");
    for (const f of findings.filter((x) => x.kind === "user-agent")) {
      expect(f.proposal.suggestedAction).toBe("log");
    }
  });

  it("caps the keys held per dimension in the window and in the baseline", () => {
    const config = { ...DEFAULT_DETECTOR_CONFIG, maxKeysPerDimension: 50 };
    const state = createDetectorState();
    const spread = (w: number, shift: number) =>
      Array.from({ length: 500 }, (_, i) =>
        entry(w, i, {
          ip: `10.${shift + Math.floor(i / 250)}.${i % 250}.1`,
          userAgent: `agent-${shift}-${i}/1.0`,
        }),
      );
    ingestEntries(state, spread(0, 0), config);
    expect(state.window.cidr.keys.size).toBe(50);
    expect(state.window.cidr.unattributed).toBe(450);
    expect(state.window.cidr.requests).toBe(500);
    expect(state.window["user-agent"].keys.size).toBe(50);
    for (let w = 1; w < 20; w++) ingestEntries(state, spread(w, w * 2), config);
    closeWindow(state, config);
    expect(state.baseline.cidr.keys.size).toBe(50);
    expect(state.baseline["user-agent"].keys.size).toBe(50);
    expect(state.baseline.cidr.requests).toBe(20 * 500);
  });

  it("decays the baseline once it holds baselineWindows windows", () => {
    const config = { ...DEFAULT_DETECTOR_CONFIG, baselineWindows: 4 };
    const state = createDetectorState();
    for (let w = 0; w < 40; w++) ingestEntries(state, normalWindow(w), config);
    closeWindow(state, config);
    expect(state.baseline.country.requests).toBeLessThanOrEqual(4 * 300);
    expect(state.baseline.country.requests).toBeGreaterThan(3 * 300);
  });

  it("absorbs entries one window late and drops older ones", () => {
    const state = createDetectorState();
    ingestEntries(state, [entry(5, 0, {}), entry(4, 0, {}), entry(2, 0, {})]);
    expect(state.window.country.requests).toBe(2);
    expect(state.droppedLate).toBe(1);
  });

  it("produces the same findings after a JSON round trip of the state", () => {
    const live = warmState();
    ingestEntries(live, normalWindow(BASELINE_WINDOWS).slice(0, 120));
    const restored = restoreDetectorState(JSON.parse(JSON.stringify(snapshotDetectorState(live))));
    if (!restored.ok) throw new Error("snapshot must restore");
    const rest = [
      ...normalWindow(BASELINE_WINDOWS).slice(120),
      ...burst(BASELINE_WINDOWS, 200, { userAgent: "__proto__/1.0" }),
    ];
    const fromLive = runWindow(live, rest);
    const fromRestored = runWindow(restored.value, rest);
    expect(fromRestored).toEqual(fromLive);
    expect(fromLive.map((f) => f.key)).toContain("__proto__");
    expect(snapshotDetectorState(restored.value)).toEqual(snapshotDetectorState(live));
  });

  it("rejects a snapshot that does not match the schema", () => {
    expect(restoreDetectorState({ version: 2 })).toEqual({ ok: false, error: "invalid_snapshot" });
    expect(restoreDetectorState(null)).toEqual({ ok: false, error: "invalid_snapshot" });
  });
});

describe("concentration rules", () => {
  it("do not flag an origin whose own baseline already had that ratio", () => {
    const state = createDetectorState();
    const withMonitor = (w: number) => [
      ...normalWindow(w),
      ...Array.from({ length: 60 }, (_, i) =>
        entry(w, i, { ip: "190.0.250.7", path: "/login", status: 401 }),
      ),
    ];
    for (let w = 0; w < BASELINE_WINDOWS; w++) ingestEntries(state, withMonitor(w));
    closeWindow(state);
    expect(runWindow(state, withMonitor(BASELINE_WINDOWS))).toEqual([]);
  });
});
