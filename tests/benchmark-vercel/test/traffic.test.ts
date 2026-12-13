import { describe, expect, it } from "vitest";
import { MAX_REQUESTS_PER_ARM, MAX_REQUESTS_PER_SECOND, parseConfig } from "../src/config";
import { TRAFFIC_CATEGORIES, classify, generateTraffic, resolveTarget } from "../src/traffic";

describe("traffic generator", () => {
  it("is a pure function of the seed", () => {
    const a = generateTraffic({ seed: 42, total: 200 });
    expect(generateTraffic({ seed: 42, total: 200 })).toEqual(a);
    expect(generateTraffic({ seed: 43, total: 200 })).not.toEqual(a);
  });

  it("splits the volume evenly between labels and covers every category", () => {
    const plan = generateTraffic({ seed: 1, total: 301 });
    expect(plan).toHaveLength(301);
    expect(plan.map((r) => r.index)).toEqual(plan.map((_, i) => i));
    expect(plan.filter((r) => r.label === "legit")).toHaveLength(151);
    expect(plan.filter((r) => r.label === "attack")).toHaveLength(150);
    for (const label of ["legit", "attack"] as const) {
      const counts = TRAFFIC_CATEGORIES[label].map((c) => plan.filter((r) => r.label === label && r.category === c).length);
      expect(Math.min(...counts)).toBeGreaterThan(0);
      expect(Math.max(...counts) - Math.min(...counts)).toBeLessThanOrEqual(1);
    }
  });

  it("only plans origin-relative requests and never a body on a bodiless method", () => {
    for (const request of generateTraffic({ seed: 9, total: 400 })) {
      expect(request.path).toMatch(/^\/[^/]/);
      expect(request.headers["user-agent"]).toBeTruthy();
      if (request.body !== undefined) expect(request.method).toBe("POST");
    }
  });

  it("keeps the scanner user agent out of legitimate traffic", () => {
    const plan = generateTraffic({ seed: 3, total: 400 });
    expect(plan.filter((r) => r.label === "legit").some((r) => /nikto/i.test(r.headers["user-agent"] ?? ""))).toBe(false);
    expect(plan.filter((r) => r.category === "scanner-user-agent").every((r) => /nikto/i.test(r.headers["user-agent"] ?? ""))).toBe(true);
  });
});

describe("target guard", () => {
  const refused = (env: Record<string, string | undefined>) => {
    const target = resolveTarget(env);
    return target.ok ? "accepted" : target.error;
  };

  it("accepts a .vercel.app origin over https", () => {
    const target = resolveTarget({ VERCEL_TEST_URL: "https://immune-edge-target.vercel.app/" });
    expect(target).toMatchObject({ ok: true, value: { origin: "https://immune-edge-target.vercel.app", host: "immune-edge-target.vercel.app" } });
  });

  it("refuses anything else", () => {
    expect(refused({})).toMatch(/required/);
    expect(refused({ VERCEL_TEST_URL: "not a url" })).toMatch(/valid URL/);
    expect(refused({ VERCEL_TEST_URL: "https://example.com" })).toMatch(/\.vercel\.app/);
    expect(refused({ VERCEL_TEST_URL: "https://vercel.app.example.com" })).toMatch(/\.vercel\.app/);
    expect(refused({ VERCEL_TEST_URL: "https://evilvercel.app" })).toMatch(/\.vercel\.app/);
    expect(refused({ VERCEL_TEST_URL: "http://x.vercel.app" })).toMatch(/https/);
    expect(refused({ VERCEL_TEST_URL: "https://user:pw@x.vercel.app" })).toMatch(/credentials/);
    expect(refused({ VERCEL_TEST_URL: "https://x.vercel.app/api/login" })).toMatch(/origin/);
    expect(refused({ VERCEL_TEST_URL: "https://x.vercel.app/?next=https://example.com" })).toMatch(/origin/);
  });

  it("makes BENCH_ALLOWED_HOST the only accepted host when it is set", () => {
    expect(refused({ VERCEL_TEST_URL: "https://x.vercel.app", BENCH_ALLOWED_HOST: "y.vercel.app" })).toMatch(/BENCH_ALLOWED_HOST/);
    expect(refused({ VERCEL_TEST_URL: "https://bench.example.com", BENCH_ALLOWED_HOST: "bench.example.com" })).toBe("accepted");
    expect(refused({ VERCEL_TEST_URL: "http://bench.example.com", BENCH_ALLOWED_HOST: "bench.example.com" })).toMatch(/https/);
    expect(refused({ VERCEL_TEST_URL: "http://127.0.0.1:4010", BENCH_ALLOWED_HOST: "127.0.0.1:4010" })).toBe("accepted");
    expect(refused({ VERCEL_TEST_URL: "http://127.0.0.1:4010" })).toMatch(/\.vercel\.app/);
  });
});

describe("classification", () => {
  it("separates the app's own refusals from the edge's", () => {
    expect(classify(403, new Headers({ "x-reached-app": "1" }))).toBe("app");
    expect(classify(403, new Headers({ "x-vercel-mitigated": "deny" }))).toBe("edge");
    expect(classify(403, new Headers())).toBe("edge");
    expect(classify(429, new Headers())).toBe("edge");
    expect(classify(404, new Headers())).toBe("platform");
    expect(classify(200, new Headers())).toBe("platform");
  });
});

describe("config", () => {
  it("defaults to a small, slow run", () => {
    const config = parseConfig({});
    expect(config).toMatchObject({ ok: true, value: { requests: 300, minIntervalMs: 250, maxRules: null } });
  });

  it("refuses volumes and rates above the ceilings", () => {
    expect(parseConfig({ BENCH_REQUESTS: String(MAX_REQUESTS_PER_ARM + 1) }).ok).toBe(false);
    expect(parseConfig({ BENCH_RPS: String(MAX_REQUESTS_PER_SECOND + 1) }).ok).toBe(false);
    expect(parseConfig({ BENCH_RPS: "0" }).ok).toBe(false);
    expect(parseConfig({ BENCH_REQUESTS: "abc" }).ok).toBe(false);
    expect(parseConfig({ BENCH_RPS: "2", BENCH_REQUESTS: "50", BENCH_MAX_RULES: "3" })).toMatchObject({
      ok: true,
      value: { requests: 50, minIntervalMs: 500, maxRules: 3 },
    });
  });
});
