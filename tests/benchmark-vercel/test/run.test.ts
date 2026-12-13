import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { VercelEnforcer } from "@immune/enforcer-vercel";
import { afterEach, beforeEach, expect, it } from "vitest";
import { APP_MANIFEST } from "../src/app-manifest";
import { writeResults } from "../src/report";
import { derivePolicies } from "../src/rules";
import { type RunConfig, runBenchmark } from "../src/run";
import { type BenchTarget, resolveTarget } from "../src/traffic";
import { FAKE_TOKEN, type FakeVercelOptions, startFakeVercel } from "./fake-vercel";

const config: RunConfig = {
  seed: 7,
  requests: 150,
  minIntervalMs: 0,
  propagationTimeoutMs: 3000,
  pollIntervalMs: 5,
  maxRules: null,
  scannerUserAgents: ["Nikto"],
};

type Fake = Awaited<ReturnType<typeof startFakeVercel>>;
let fake: Fake | undefined;
afterEach(() => {
  fake?.close();
  fake = undefined;
});

async function setup(options: FakeVercelOptions = {}) {
  const started = await startFakeVercel(options);
  fake = started;
  const target = resolveTarget({ VERCEL_TEST_URL: started.origin, BENCH_ALLOWED_HOST: started.host });
  if (!target.ok) throw new Error(target.error);
  const enforcer = new VercelEnforcer({ projectId: "prj_fake", token: FAKE_TOKEN, fetch: started.apiFetch });
  return { fake: started, target: target.value, enforcer };
}

let outDir = "";
beforeEach(async () => {
  outDir = await mkdtemp(join(tmpdir(), "bench-vercel-"));
  return () => rm(outDir, { recursive: true, force: true });
});

it("measures both arms against the same plan, deploys through the enforcer and leaves the project clean", async () => {
  const { fake, target, enforcer } = await setup({ propagationMs: 60 });
  const run = await runBenchmark(config, { enforcer, target, fetch });
  if (!run.ok) throw new Error(run.error.message);
  const { arms, policies, coverage, deployToEffect, rollback } = run.value;

  expect(arms.before.observations.map((o) => [o.index, o.method, o.path])).toEqual(
    arms.after.observations.map((o) => [o.index, o.method, o.path]),
  );
  expect(arms.before.metrics.attack).toMatchObject({ total: 75, edgeBlocked: 0, reachedApp: 75 });
  expect(arms.before.metrics.legit).toMatchObject({ total: 75, edgeBlocked: 0, reachedApp: 75 });
  expect(arms.before.metrics.precision).toBeNull();
  expect(arms.before.metrics.recall).toBe(0);

  expect(policies.every((p) => p.deployed && p.firstBlockedMs !== null)).toBe(true);
  const expectedBlocked = coverage.filter((c) => c.label === "attack").reduce((sum, c) => sum + c.matchedByDeployedPolicy, 0);
  expect(expectedBlocked).toBeGreaterThan(0);
  expect(arms.after.metrics.attack.edgeBlocked).toBe(expectedBlocked);
  expect(arms.after.metrics.attack.reachedApp).toBe(75 - expectedBlocked);
  expect(arms.after.metrics.legit).toMatchObject({ edgeBlocked: 0, reachedApp: 75 });
  expect(arms.after.metrics.precision).toBe(1);
  expect(arms.after.metrics.recall).toBeCloseTo(expectedBlocked / 75);
  const after = (category: string) => arms.after.metrics.byCategory.find((c) => c.category === category);
  expect(after("method-tampering")).toMatchObject({ edgeBlocked: after("method-tampering")?.total, reachedApp: 0 });
  expect(after("scanner-user-agent")).toMatchObject({ edgeBlocked: after("scanner-user-agent")?.total });
  for (const category of ["login-brute-force", "admin-access", "unexpected-content-type"])
    expect(after(category)).toMatchObject({ edgeBlocked: 0 });

  expect(deployToEffect.timedOut).toBe(false);
  expect(deployToEffect.ms).toBeGreaterThanOrEqual(60);
  expect(rollback).toMatchObject({ clean: true, appHealthy: true, timedOut: false });
  expect(rollback.policies.every((p) => p.status === "absent")).toBe(true);
  expect(fake.rules).toEqual([]);
  expect(fake.counters).toMatchObject({ inserts: 5, removes: 5 });

  const written = await writeResults(run.value, outDir);
  if (!written.ok) throw new Error(written.error);
  const json = await readFile(written.value.json, "utf8");
  const report = await readFile(written.value.report, "utf8");
  expect(JSON.parse(json)).toMatchObject({ targetHost: fake.host, config: { seed: 7, requestsPerArm: 150 } });
  expect(json + report).not.toContain(FAKE_TOKEN);
  expect(json + report).not.toContain("prj_fake");
  expect(report).toContain(`| Attacks stopped at the edge | 0 | ${expectedBlocked} |`);
  expect(report).toContain("| Legitimate requests stopped at the edge (false positives) | 0 | 0 |");
  expect(report).toContain("**login-brute-force**");
});

it("refuses to start when a benchmark rule is already on the project, and does not touch it", async () => {
  const { fake, target, enforcer } = await setup();
  const derived = derivePolicies(APP_MANIFEST, { scannerUserAgents: ["Nikto"] });
  if (!derived.ok || !derived.value[0]) throw new Error("no policies");
  expect((await enforcer.deployPolicy(derived.value[0].policy)).ok).toBe(true);
  const appRequestsBefore = fake.counters.app + fake.counters.blocked;

  const run = await runBenchmark(config, { enforcer, target, fetch });
  expect(run).toMatchObject({ ok: false, error: { stage: "preflight", rollback: null } });
  expect(fake.rules).toHaveLength(1);
  expect(fake.counters.removes).toBe(0);
  expect(fake.counters.app + fake.counters.blocked - appRequestsBefore).toBe(1);
});

it("refuses a host that does not answer as the example target", async () => {
  const { enforcer, fake } = await setup();
  const other = createServer((_req, res) => res.writeHead(200, { "content-type": "application/json" }).end('{"ok":true}'));
  other.listen(0, "127.0.0.1");
  await once(other, "listening");
  try {
    const address = other.address();
    if (!address || typeof address === "string") throw new Error("no port");
    const host = `127.0.0.1:${address.port}`;
    const target = resolveTarget({ VERCEL_TEST_URL: `http://${host}`, BENCH_ALLOWED_HOST: host });
    if (!target.ok) throw new Error(target.error);
    const run = await runBenchmark(config, { enforcer, target: target.value, fetch });
    expect(run).toMatchObject({ ok: false, error: { stage: "preflight" } });
    expect(fake.counters.inserts).toBe(0);
  } finally {
    other.close();
  }
});

it("rolls every rule back when the after arm stops getting answers", async () => {
  const { fake, target, enforcer } = await setup();
  let afterArm = false;
  const failing: typeof fetch = (input, init) => {
    if (afterArm && fake.rules.length > 0) return Promise.reject(new TypeError("fetch failed"));
    return fetch(input, init);
  };
  const run = await runBenchmark(config, {
    enforcer,
    target,
    fetch: failing,
    onProgress: (message) => {
      if (message.startsWith("after arm")) afterArm = true;
    },
  });
  expect(run).toMatchObject({
    ok: false,
    error: { stage: "after", rollback: { clean: true, appHealthy: true } },
  });
  expect(fake.counters.inserts).toBe(5);
  expect(fake.rules).toEqual([]);
});

it("rolls every rule back when the after arm throws", async () => {
  const { fake, target, enforcer } = await setup();
  const run = runBenchmark(config, {
    enforcer,
    target,
    fetch,
    onProgress: (message) => {
      if (message.startsWith("after arm")) throw new Error("bug in the after arm");
    },
  });
  await expect(run).rejects.toThrow("bug in the after arm");
  expect(fake.counters.inserts).toBe(5);
  expect(fake.rules).toEqual([]);
});

it("deploys only what fits the rule budget and says which policies were left out", async () => {
  const { fake, target, enforcer } = await setup();
  const run = await runBenchmark({ ...config, maxRules: 2 }, { enforcer, target, fetch });
  if (!run.ok) throw new Error(run.error.message);
  expect(run.value.policies.map((p) => p.deployed)).toEqual([true, true, false, false, false]);
  expect(run.value.policies[2]?.notDeployedReason).toMatch(/rule budget of 2/);
  expect(run.value.provider).toMatchObject({ ruleLimit: null, ruleBudget: 2 });
  expect(run.value.arms.after.metrics.byCategory.find((c) => c.category === "method-tampering")).toMatchObject({ edgeBlocked: 0 });
  expect(fake.counters).toMatchObject({ inserts: 2, removes: 2 });
  expect(fake.rules).toEqual([]);
});

it("keeps measuring with the rules the provider accepted and records the ones it refused", async () => {
  const { fake, target, enforcer } = await setup({ ruleLimit: 1 });
  const run = await runBenchmark(config, { enforcer, target, fetch });
  if (!run.ok) throw new Error(run.error.message);
  expect(run.value.policies.map((p) => p.deployed)).toEqual([true, false, false, false, false]);
  expect(run.value.policies[1]?.notDeployedReason).toBe("Vercel HTTP 400");
  expect(run.value.rollback.clean).toBe(true);
  expect(fake.rules).toEqual([]);
});

it("reports a rollback that could not be confirmed", async () => {
  const { fake, target } = await setup();
  let breakApi = false;
  const enforcer = new VercelEnforcer({
    projectId: "prj_fake",
    token: FAKE_TOKEN,
    fetch: (input, init) => (breakApi ? Promise.reject(new TypeError("fetch failed")) : fake.apiFetch(input, init)),
  });
  const run = await runBenchmark(
    { ...config, propagationTimeoutMs: 200 },
    {
      enforcer,
      target: target satisfies BenchTarget,
      fetch,
      onProgress: (message) => {
        if (message.startsWith("after arm")) breakApi = true;
      },
    },
  );
  if (!run.ok) throw new Error(run.error.message);
  expect(run.value.rollback.clean).toBe(false);
  expect(run.value.rollback.policies.every((p) => !p.rolledBack && p.status === "unknown")).toBe(true);
  expect(fake.rules).toHaveLength(5);
});
