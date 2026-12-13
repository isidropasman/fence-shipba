import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { VERIFICATION_RESULTS, type VerificationJob } from "@immune/shared-types";
import { beforeAll, describe, expect, it } from "vitest";
import { LEDGERLY_IMAGE, demoAEnvelope, demoCEnvelope, ledgerlyTarget, regressionEnvelope } from "../../../apps/demo-app/src/envelopes";
import {
  ConcurrencyLimitedRunner,
  DockerSandboxRunner,
  ProcessSandboxRunner,
  type SandboxRunner,
  type SandboxSpec,
  buildDockerArgs,
  dockerAvailable,
  findProductionCredentials,
} from "../src/runner";
import { skipBecause } from "../../../tests/e2e/helpers";
import { type PhaseSummary, classifyVerification, runVerification } from "../src/verification";

const harnessPath = resolve(dirname(fileURLToPath(import.meta.url)), "../dist/harness.cjs");

let docker = false;
let image = false;
beforeAll(async () => {
  docker = await dockerAvailable();
  if (docker) {
    try {
      execFileSync("docker", ["image", "inspect", LEDGERLY_IMAGE], { stdio: "ignore" });
      image = true;
    } catch {
      image = false;
    }
  }
});

const spec = (overrides: Partial<SandboxSpec> = {}): SandboxSpec => ({ image: LEDGERLY_IMAGE, command: ["node", "-e", "process.exit(0)"], env: {}, timeoutMs: 20_000, ...overrides });

const job = (kind: VerificationJob["kind"]): VerificationJob => ({
  id: "ver-test",
  tenantId: "t",
  applicationId: "a",
  incidentId: null,
  kind,
  target: {},
  status: "running",
  result: null,
  securityTestsPass: null,
  regressionTestsPass: null,
  evidence: [],
  limitations: [],
  createdAt: Date.now(),
  finishedAt: null,
});

const DEMO_A_POLICY = {
  id: "pol-ledgerly-settings-proto-keys",
  revision: 1,
  category: "global-vulnerability",
  title: "Deny prototype-pollution key names on PUT /settings",
  scope: { methods: ["PUT"], routes: ["/settings"] },
  conditions: { field: "request.bodyKeys", operator: "intersects", value: ["__proto__", "constructor", "prototype"] },
  onMissingContext: "no-match",
  action: { type: "deny" },
  mode: "enforce",
  priority: 500,
};

describe("docker run arguments", () => {
  it("carries every isolation flag and passes values as separate argv entries", () => {
    const args = buildDockerArgs(spec({ env: { A: "x; rm -rf /" }, mounts: [{ hostPath: "/h/harness.cjs", containerPath: "/appclone/harness.cjs" }] }), "appclone-x");
    const pair = (flag: string) => args[args.indexOf(flag) + 1];
    expect(args[0]).toBe("run");
    expect(args).toContain("--rm");
    expect(pair("--network")).toBe("none");
    expect(args).toContain("--read-only");
    expect(pair("--tmpfs")).toContain("noexec");
    expect(pair("--cap-drop")).toBe("ALL");
    expect(pair("--security-opt")).toBe("no-new-privileges");
    expect(pair("--user")).toBe("1000:1000");
    expect(pair("--cpus")).toBe("1");
    expect(pair("--memory")).toBe("512m");
    expect(pair("--memory-swap")).toBe("512m");
    expect(pair("--pids-limit")).toBe("256");
    expect(pair("--mount")).toBe("type=bind,source=/h/harness.cjs,target=/appclone/harness.cjs,readonly");
    expect(pair("--env")).toBe("A=x; rm -rf /");
    expect(args).not.toContain("--privileged");
    expect(args.some((arg) => arg.startsWith("--publish") || arg === "-p")).toBe(false);
  });
});

describe("credential refusal", () => {
  it("flags production-looking variables by name and by value", () => {
    expect(
      findProductionCredentials({
        DATABASE_URL: "x",
        AWS_SECRET_ACCESS_KEY: "x",
        ANTHROPIC_API_KEY: "x",
        INNOCENT: "postgres://user:pw@db.internal/prod",
        TOKEN_LIKE: "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        IMMUNE_API_KEY: "immune_ak_realrealreal",
        PORT: "4201",
        FIXED: "1",
      }),
    ).toEqual(["ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "IMMUNE_API_KEY", "INNOCENT", "TOKEN_LIKE"]);
    expect(findProductionCredentials({ IMMUNE_API_KEY: "appclone-synthetic-abc", NODE_ENV: "production" })).toEqual([]);
  });

  it.each([["docker", new DockerSandboxRunner()], ["process", new ProcessSandboxRunner()]] as const)("%s runner refuses to start", async (_name, runner) => {
    const result = await runner.run(spec({ env: { DATABASE_URL: "postgres://prod" } }));
    expect(result).toEqual({ ok: false, error: { code: "production-credentials", keys: ["DATABASE_URL"] } });
  });

  it("refuses a root container user", async () => {
    const result = await new DockerSandboxRunner({ user: "0:0" }).run(spec());
    expect(result.ok).toBe(false);
  });
});

describe("classification", () => {
  const phase = (overrides: Partial<PhaseSummary>): PhaseSummary => ({ ran: true, timedOut: false, appStarted: true, staged: true, securityViolated: true, behaviorHolds: true, policyActive: true, ...overrides });
  it("uses only the six contract results", () => {
    const cases = [
      classifyVerification(phase({ ran: false }), null),
      classifyVerification(phase({ appStarted: false }), null),
      classifyVerification(phase({ staged: false }), null),
      classifyVerification(phase({ securityViolated: false }), null),
      classifyVerification(phase({}), null),
      classifyVerification(phase({}), phase({ ran: false, timedOut: true })),
      classifyVerification(phase({}), phase({ policyActive: false, securityViolated: false })),
      classifyVerification(phase({}), phase({ securityViolated: true })),
      classifyVerification(phase({}), phase({ securityViolated: false, behaviorHolds: false })),
      classifyVerification(phase({}), phase({ securityViolated: false })),
    ];
    expect(cases.map((c) => c.result)).toEqual([
      "inconclusive",
      "insufficient-fidelity",
      "insufficient-fidelity",
      "not-reproduced-under-tested-conditions",
      "vulnerability-reproduced",
      "inconclusive",
      "inconclusive",
      "vulnerability-reproduced",
      "regression-detected",
      "mitigation-verified-under-tested-conditions",
    ]);
    for (const c of cases) expect(VERIFICATION_RESULTS).toContain(c.result);
  });

  it("never reports a failed reproduction as passing security tests", () => {
    for (const baseline of [phase({ securityViolated: false }), phase({ staged: false }), phase({ appStarted: false }), phase({ ran: false })]) {
      const c = classifyVerification(baseline, null);
      expect(c.securityTestsPass).toBeNull();
      expect(c.result).not.toBe("mitigation-verified-under-tested-conditions");
    }
  });
});

describe("concurrency cap", () => {
  it("never runs more sandboxes than the cap", async () => {
    let active = 0;
    let peak = 0;
    const slow: SandboxRunner = {
      isolation: "process-low-isolation",
      limitations: [],
      async run() {
        active++;
        peak = Math.max(peak, active);
        await new Promise((resolve) => setTimeout(resolve, 30));
        active--;
        return { ok: true, value: { isolation: "process-low-isolation", exitCode: 0, stdout: "", stderr: "", timedOut: false, durationMs: 30 } };
      },
    };
    const limited = new ConcurrencyLimitedRunner(slow, 2);
    const results = await Promise.all(Array.from({ length: 7 }, () => limited.run(spec())));
    expect(results.every((r) => r.ok)).toBe(true);
    expect(peak).toBe(2);
    expect(limited.peakConcurrency).toBe(2);
  });
});

describe("process runner (low isolation fallback)", () => {
  it("kills on wall-clock timeout and scrubs the host environment", async () => {
    process.env.APPCLONE_HOST_ONLY = "leak";
    const runner = new ProcessSandboxRunner();
    const hung = await runner.run({ command: [process.execPath, "-e", "setInterval(()=>{},1000)"], env: {}, timeoutMs: 400 });
    expect(hung.ok && hung.value.timedOut).toBe(true);
    expect(hung.ok && hung.value.durationMs).toBeLessThan(5_000);
    const env = await runner.run({ command: [process.execPath, "-e", "console.log(process.env.APPCLONE_HOST_ONLY ?? 'absent')"], env: {}, timeoutMs: 10_000 });
    expect(env.ok && env.value.stdout.trim()).toBe("absent");
    expect(runner.isolation).toBe("process-low-isolation");
    expect(runner.limitations.join(" ")).toContain("LOW ISOLATION");
  });
});

describe("docker runner against a real container", () => {
  const probe = `
const os=require('os'),fs=require('fs'),net=require('net');
const out={uid:process.getuid(),ifaces:Object.keys(os.networkInterfaces())};
try{fs.writeFileSync('/app/x','1');out.rootWritable=true}catch{out.rootWritable=false}
try{fs.writeFileSync('/tmp/x','1');out.tmpWritable=true}catch{out.tmpWritable=false}
const s=net.connect({host:'1.1.1.1',port:443,timeout:3000});
const done=v=>{out.egress=v;console.log(JSON.stringify(out));process.exit(0)};
s.on('connect',()=>done('REACHED'));s.on('error',e=>done('DENIED:'+e.code));s.on('timeout',()=>done('DENIED:timeout'));`;

  it("has no network, a read-only root and a non-root user", async (ctx) => {
    if (!docker || !image) return skipBecause(ctx, `needs Docker and the ${LEDGERLY_IMAGE} image (pnpm --filter @immune/demo-app docker:build); docker=${docker} image=${image}`);
    const result = await new DockerSandboxRunner().run(spec({ command: ["node", "-e", probe] }));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const observed = JSON.parse(result.value.stdout) as { uid: number; ifaces: string[]; rootWritable: boolean; tmpWritable: boolean; egress: string };
    expect(observed.egress).toMatch(/^DENIED/);
    expect(observed.ifaces.every((name) => name === "lo")).toBe(true);
    expect(observed.rootWritable).toBe(false);
    expect(observed.tmpWritable).toBe(true);
    expect(observed.uid).toBe(1000);
  });

  it("removes the container on timeout", async (ctx) => {
    if (!docker || !image) return skipBecause(ctx, "needs Docker and the Ledgerly image");
    const result = await new DockerSandboxRunner().run(spec({ command: ["node", "-e", "setInterval(()=>{},1000)"], timeoutMs: 2_000 }));
    expect(result.ok && result.value.timedOut).toBe(true);
    const left = execFileSync("docker", ["ps", "--all", "--quiet", "--filter", "name=appclone-"], { encoding: "utf8" }).trim();
    expect(left).toBe("");
  });
});

describe("verification workflow on Ledgerly", () => {
  const context = (ctx: { skip: () => void; task: { name: string } }) => {
    if (!docker || !image) {
      skipBecause(ctx, `needs Docker and the ${LEDGERLY_IMAGE} image; docker=${docker} image=${image}`);
      throw new Error("skipped");
    }
    return { runner: new ConcurrencyLimitedRunner(new DockerSandboxRunner(), 2), harnessPath, timeoutMs: 90_000 };
  };

  it("Demo A: reproduces on the baseline, then the signed policy on the real agent mitigates without regressions", async (ctx) => {
    const base = context(ctx);
    const done = await runVerification(job("policy-validation"), { ...base, baseline: ledgerlyTarget("docker"), candidate: { kind: "policy", policy: DEMO_A_POLICY }, securityEnvelope: demoAEnvelope(), regressionEnvelope: regressionEnvelope() });
    expect(done.evidence.map((e) => `${e.step}=${e.outcome}`), JSON.stringify(done.evidence, null, 1)).toEqual([
      "static-validation=passed",
      "sign-bundle=signed",
      "baseline-security-test=security-property-violated",
      "candidate-policy-security-and-regression=properties-hold",
      "classification=mitigation-verified-under-tested-conditions",
    ]);
    expect(done).toMatchObject({ status: "completed", result: "mitigation-verified-under-tested-conditions", securityTestsPass: true, regressionTestsPass: true });
    expect(done.limitations.join(" ")).toContain("not a boundary for arbitrary hostile workloads");
  }, 240_000);

  it("Demo A: an over-broad policy is classified as a regression", async (ctx) => {
    const base = context(ctx);
    const broad = { ...DEMO_A_POLICY, id: "pol-too-broad", conditions: undefined };
    const done = await runVerification(job("policy-validation"), { ...base, baseline: ledgerlyTarget("docker"), candidate: { kind: "policy", policy: broad }, securityEnvelope: demoAEnvelope(), regressionEnvelope: regressionEnvelope() });
    expect(done, JSON.stringify(done.evidence, null, 1)).toMatchObject({ result: "regression-detected", securityTestsPass: true, regressionTestsPass: false });
  }, 240_000);

  it("Demo C: the fixed build closes the tenant-boundary flaw", async (ctx) => {
    const base = context(ctx);
    const done = await runVerification(job("remediation-verification"), { ...base, baseline: ledgerlyTarget("docker", "affected"), candidate: { kind: "fixed-build", target: ledgerlyTarget("docker", "fixed") }, securityEnvelope: demoCEnvelope(), regressionEnvelope: regressionEnvelope("fixed") });
    expect(done, JSON.stringify(done.evidence, null, 1)).toMatchObject({ status: "completed", result: "mitigation-verified-under-tested-conditions", securityTestsPass: true, regressionTestsPass: true });
  }, 240_000);

  it("a baseline that does not reproduce is not reported as safe", async (ctx) => {
    const base = context(ctx);
    const done = await runVerification(job("remediation-verification"), { ...base, baseline: ledgerlyTarget("docker", "fixed"), candidate: { kind: "fixed-build", target: ledgerlyTarget("docker", "fixed") }, securityEnvelope: demoCEnvelope("fixed"), regressionEnvelope: regressionEnvelope("fixed") });
    expect(done).toMatchObject({ result: "not-reproduced-under-tested-conditions", securityTestsPass: null, regressionTestsPass: null });
  }, 240_000);

  it("a scenario that cannot be staged is insufficient fidelity", async (ctx) => {
    const base = context(ctx);
    const broken = { ...ledgerlyTarget("docker"), command: ["node", "missing.cjs"] };
    const done = await runVerification(job("policy-validation"), { ...base, baseline: broken, candidate: { kind: "policy", policy: DEMO_A_POLICY }, securityEnvelope: demoAEnvelope(), regressionEnvelope: regressionEnvelope() });
    expect(done).toMatchObject({ result: "insufficient-fidelity", securityTestsPass: null });
  }, 240_000);

  it("rejects a candidate that fails static validation before any sandbox starts", async () => {
    const done = await runVerification(job("policy-validation"), { runner: new ProcessSandboxRunner(), harnessPath, baseline: ledgerlyTarget("process"), candidate: { kind: "policy", policy: { ...DEMO_A_POLICY, action: { type: "eval" } } }, securityEnvelope: demoAEnvelope(), regressionEnvelope: regressionEnvelope() });
    expect(done).toMatchObject({ status: "failed", result: null });
    expect(done.evidence[0]).toMatchObject({ step: "static-validation", outcome: "rejected" });
  });
});
