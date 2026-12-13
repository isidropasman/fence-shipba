import { validatePolicyStatic } from "@immune/policy-engine";
import { BUNDLE_SCHEMA_VERSION, BundledPolicySchema, type PolicyBundle } from "@immune/policy-schema";
import { generateSigningKey, newNonce, signBundle } from "@immune/security";
import type { VerificationJob, VerificationResult } from "@immune/shared-types";
import type { ReplayEnvelope } from "./envelope";
import { type HarnessPlan, type HarnessResult, PLAN_ENV, RESULT_PREFIX } from "./harness/protocol";
import { type SandboxRunner, type SandboxSpec, syntheticAgentKey } from "./runner";

export interface SandboxTarget {
  /** Docker runner: image holding the application build and the runtime agent. */
  image?: string;
  /** Process runner: directory the application command runs from. */
  cwd?: string;
  command: string[];
  /** Synthetic configuration for the application process. */
  env: Record<string, string>;
  appPort: number;
  controlPort: number;
  readyPath: string;
  /** NODE_OPTIONS that preload the runtime agent, e.g. `--require @immune/node/register`. */
  agentNodeOptions: string;
  appVersion: string;
  deploymentId: string;
}

export type Candidate = { kind: "policy"; policy: unknown } | { kind: "fixed-build"; target: SandboxTarget };

export interface VerificationContext {
  runner: SandboxRunner;
  /** Host path of the bundled in-sandbox harness (`packages/appclone/dist/harness.cjs`). */
  harnessPath: string;
  baseline: SandboxTarget;
  candidate: Candidate;
  securityEnvelope: ReplayEnvelope;
  regressionEnvelope: ReplayEnvelope;
  timeoutMs?: number;
  now?: () => number;
}

export interface PhaseSummary {
  /** The sandbox ran to completion and produced a parseable result. */
  ran: boolean;
  timedOut: boolean;
  appStarted: boolean;
  /** Every setup step of every envelope succeeded and every property was observed. */
  staged: boolean;
  /** True when at least one expected security property did not hold. Null when unobserved. */
  securityViolated: boolean | null;
  behaviorHolds: boolean | null;
  /** Policy candidates only: the agent acknowledged the candidate bundle as active. */
  policyActive: boolean | null;
}

export interface Classification {
  result: VerificationResult;
  securityTestsPass: boolean | null;
  regressionTestsPass: boolean | null;
  reason: string;
}

/**
 * A baseline that does not reproduce is never reported as "safe": it is either `not-reproduced-under-tested-conditions`
 * (the scenario was staged and the property held) or `insufficient-fidelity` (the scenario could not be staged).
 */
export function classifyVerification(baseline: PhaseSummary, candidate: PhaseSummary | null): Classification {
  const none = { securityTestsPass: null, regressionTestsPass: null };
  if (!baseline.ran) return { result: "inconclusive", ...none, reason: baseline.timedOut ? "baseline sandbox timed out" : "baseline sandbox produced no result" };
  if (!baseline.appStarted || !baseline.staged || baseline.securityViolated === null) {
    return { result: "insufficient-fidelity", ...none, reason: "the baseline scenario could not be staged in the sandbox; this says nothing about the application's safety" };
  }
  if (!baseline.securityViolated) {
    return { result: "not-reproduced-under-tested-conditions", ...none, reason: "the baseline security test did not reproduce the issue; the sandbox may differ from production, so no mitigation claim is made" };
  }
  if (!candidate) return { result: "vulnerability-reproduced", securityTestsPass: false, regressionTestsPass: null, reason: "issue reproduced on the baseline; no candidate was evaluated" };
  if (!candidate.ran) return { result: "inconclusive", ...none, reason: candidate.timedOut ? "candidate sandbox timed out" : "candidate sandbox produced no result" };
  if (!candidate.appStarted || !candidate.staged || candidate.securityViolated === null) {
    return { result: "insufficient-fidelity", ...none, reason: "the candidate scenario could not be staged in the sandbox" };
  }
  if (candidate.policyActive === false) return { result: "inconclusive", ...none, reason: "the candidate policy was never active on the runtime agent, so the retest does not measure it" };
  if (candidate.securityViolated) return { result: "vulnerability-reproduced", securityTestsPass: false, regressionTestsPass: candidate.behaviorHolds, reason: "the issue still reproduces with the candidate applied" };
  if (candidate.behaviorHolds !== true) return { result: "regression-detected", securityTestsPass: true, regressionTestsPass: false, reason: "the candidate stops the issue but breaks a legitimate workflow" };
  return { result: "mitigation-verified-under-tested-conditions", securityTestsPass: true, regressionTestsPass: true, reason: "issue reproduced on the baseline, not with the candidate; legitimate workflows unchanged" };
}

export function parseHarnessOutput(stdout: string): HarnessResult | null {
  const line = stdout.split("\n").find((candidate) => candidate.startsWith(RESULT_PREFIX));
  if (!line) return null;
  try {
    const parsed: unknown = JSON.parse(line.slice(RESULT_PREFIX.length));
    if (typeof parsed !== "object" || parsed === null || !("envelopes" in parsed) || !Array.isArray(parsed.envelopes) || !("agent" in parsed)) return null;
    return parsed as HarnessResult;
  } catch {
    return null;
  }
}

export function summarize(result: HarnessResult | null, timedOut: boolean, revision: number | null): PhaseSummary {
  if (!result) return { ran: false, timedOut, appStarted: false, staged: false, securityViolated: null, behaviorHolds: null, policyActive: null };
  const properties = result.envelopes.flatMap((envelope) => envelope.properties);
  const security = properties.filter((property) => property.kind === "security");
  const behavior = properties.filter((property) => property.kind === "behavior");
  return {
    ran: true,
    timedOut,
    appStarted: result.appStarted,
    staged: result.envelopes.length > 0 && result.envelopes.every((envelope) => envelope.staged),
    securityViolated: security.length === 0 ? null : security.some((property) => !property.holds),
    behaviorHolds: behavior.length === 0 ? null : behavior.every((property) => property.holds),
    policyActive: revision === null ? null : result.agent.acks.some((ack) => ack.revision === revision && (ack.status === "active" || ack.status === "enforcement-verified")),
  };
}

const IN_CONTAINER_HARNESS = "/appclone/harness.cjs";
const SANDBOX_TENANT = "appclone-tenant";
const SANDBOX_APPLICATION = "appclone-app";

function specFor(ctx: VerificationContext, target: SandboxTarget, plan: HarnessPlan): SandboxSpec {
  const env = { [PLAN_ENV]: Buffer.from(JSON.stringify(plan), "utf8").toString("base64") };
  const timeoutMs = ctx.timeoutMs ?? 90_000;
  if (ctx.runner.isolation === "docker-hardened") {
    return { image: target.image, command: ["node", IN_CONTAINER_HARNESS], env, mounts: [{ hostPath: ctx.harnessPath, containerPath: IN_CONTAINER_HARNESS }], timeoutMs, network: { kind: "none" } };
  }
  return { cwd: target.cwd, command: [process.execPath, ctx.harnessPath], env, timeoutMs };
}

function planFor(target: SandboxTarget, envelopes: ReplayEnvelope[], agent?: HarnessPlan["agent"]): HarnessPlan {
  return {
    app: { command: target.command, env: { ...target.env, IMMUNE_APP_VERSION: target.appVersion, IMMUNE_DEPLOYMENT_ID: target.deploymentId, IMMUNE_CACHE_DIR: "/tmp/appclone-immune-cache" }, appPort: target.appPort, controlPort: target.controlPort, readyPath: target.readyPath },
    agent,
    envelopes,
    startTimeoutMs: 20_000,
    requestTimeoutMs: 8_000,
  };
}

type Evidence = VerificationJob["evidence"][number];

function describe(result: HarnessResult | null): string {
  if (!result) return "no harness result";
  const properties = result.envelopes.flatMap((envelope) => envelope.properties.map((property) => `${property.kind}:${property.id}=${property.holds ? "holds" : "VIOLATED"} (${property.observed})`));
  return [...properties, ...result.problems, ...result.envelopes.flatMap((envelope) => envelope.problems)].join("; ").slice(0, 1500);
}

/**
 * baseline security test → apply candidate (policy through the real runtime agent with a locally signed bundle, or the
 * fixed build) → security test again → legitimate-workflow regression → classification. Each phase is its own
 * ephemeral sandbox. Never throws for domain outcomes; the returned job carries evidence and limitations.
 */
export async function runVerification(job: VerificationJob, ctx: VerificationContext): Promise<VerificationJob> {
  const now = ctx.now ?? Date.now;
  const evidence: Evidence[] = [];
  const limitations = [
    ...ctx.runner.limitations,
    "Synthetic data and test identities only; external dependencies are absent. Results hold for the replayed scenario, not for every variant of the issue.",
  ];
  const finish = (status: VerificationJob["status"], classification: Classification | null): VerificationJob => ({
    ...job,
    status,
    result: classification?.result ?? null,
    securityTestsPass: classification?.securityTestsPass ?? null,
    regressionTestsPass: classification?.regressionTestsPass ?? null,
    evidence: classification ? [...evidence, { step: "classification", outcome: classification.result, detail: classification.reason }] : evidence,
    limitations,
    finishedAt: now(),
  });

  let agent: HarnessPlan["agent"];
  let revision: number | null = null;
  if (ctx.candidate.kind === "policy") {
    const checked = validatePolicyStatic(ctx.candidate.policy);
    const bundled = BundledPolicySchema.safeParse(ctx.candidate.policy);
    if (!checked.ok || !bundled.success) {
      evidence.push({ step: "static-validation", outcome: "rejected", detail: checked.issues.map((issue) => issue.code).join(", ").slice(0, 500) || "policy does not match the bundled policy schema" });
      return finish("failed", null);
    }
    evidence.push({ step: "static-validation", outcome: "passed", detail: `policy ${bundled.data.id} revision ${bundled.data.revision}` });
    const key = generateSigningKey();
    revision = 1;
    const issuedAt = now();
    const bundle: PolicyBundle = {
      schemaVersion: BUNDLE_SCHEMA_VERSION,
      tenantId: SANDBOX_TENANT,
      applicationId: SANDBOX_APPLICATION,
      revision,
      issuedAt,
      notBefore: issuedAt - 1_000,
      expiresAt: issuedAt + 3_600_000,
      minAgentVersion: "0.0.0",
      nonce: newNonce(),
      policies: [{ ...bundled.data, mode: "enforce" }],
      protectionPaused: false,
    };
    agent = {
      signedBundle: signBundle(bundle, key),
      trustedKeys: { [key.keyId]: { alg: key.alg, publicKeyPem: key.publicKeyPem } },
      tenantId: SANDBOX_TENANT,
      applicationId: SANDBOX_APPLICATION,
      revision,
      apiKey: syntheticAgentKey(),
      nodeOptions: ctx.baseline.agentNodeOptions,
      stubPort: ctx.baseline.controlPort + 1,
    };
    evidence.push({ step: "sign-bundle", outcome: "signed", detail: `ephemeral ${key.alg} key ${key.keyId}; bundle revision ${revision}; the private key never enters the sandbox` });
  }

  const phase = async (step: string, target: SandboxTarget, envelopes: ReplayEnvelope[], withAgent: boolean) => {
    const run = await ctx.runner.run(specFor(ctx, target, planFor(target, envelopes, withAgent ? agent : undefined)));
    if (!run.ok) {
      const detail = run.error.code === "production-credentials" ? `refused: production-looking credentials in sandbox environment (${run.error.keys.join(", ")})` : `${run.error.code}${"message" in run.error ? `: ${run.error.message}` : ""}`;
      evidence.push({ step, outcome: "sandbox-not-started", detail });
      return { failed: true as const, summary: summarize(null, false, null) };
    }
    const result = parseHarnessOutput(run.value.stdout);
    const summary = summarize(result, run.value.timedOut, withAgent ? revision : null);
    evidence.push({
      step,
      outcome: run.value.timedOut ? "timed-out" : !result ? "no-result" : summary.securityViolated ? "security-property-violated" : summary.staged ? "properties-hold" : "not-staged",
      detail: `${target.deploymentId} (${target.appVersion}) · ${run.value.isolation} · ${run.value.durationMs} ms · ${describe(result)}${result?.agent.requested ? ` · agent acks: ${result.agent.acks.map((ack) => `${ack.revision}:${ack.status}`).join(",") || "none"} · enforcement records: ${result.agent.enforcementRecords}` : ""}`,
    });
    return { failed: false as const, summary };
  };

  const baseline = await phase("baseline-security-test", ctx.baseline, [ctx.securityEnvelope], false);
  if (baseline.failed) return finish("failed", null);
  if (baseline.summary.timedOut) return finish("timed-out", classifyVerification(baseline.summary, null));
  const early = classifyVerification(baseline.summary, null);
  if (early.result !== "vulnerability-reproduced") return finish("completed", early);

  const candidateTarget = ctx.candidate.kind === "policy" ? ctx.baseline : ctx.candidate.target;
  const candidate = await phase(ctx.candidate.kind === "policy" ? "candidate-policy-security-and-regression" : "fixed-build-security-and-regression", candidateTarget, [ctx.securityEnvelope, ctx.regressionEnvelope], ctx.candidate.kind === "policy");
  if (candidate.failed) return finish("failed", null);
  return finish(candidate.summary.timedOut ? "timed-out" : "completed", classifyVerification(baseline.summary, candidate.summary));
}
