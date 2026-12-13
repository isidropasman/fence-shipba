import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { VerificationJobSchema, type VerificationJob } from "@immune/shared-types";
import { demoCEnvelope, ledgerlyTarget, regressionEnvelope } from "../../apps/demo-app/src/envelopes";
import { ConcurrencyLimitedRunner, DockerSandboxRunner, ProcessSandboxRunner, dockerAvailable } from "../../packages/appclone/src/runner";
import { runVerification } from "../../packages/appclone/src/verification";
import { api } from "./helpers";

const harnessPath = resolve(dirname(fileURLToPath(import.meta.url)), "../../packages/appclone/dist/harness.cjs");

/** Picks up one queued Demo C verification job, runs it in AppClone and reports the result through the public API. */
export async function runQueuedVerification(id: string): Promise<VerificationJob> {
  const job = VerificationJobSchema.parse((await api("GET", `/v1/verifications/${id}`)).json);
  await api("POST", `/v1/verifications/${id}/result`, { status: "running" });
  const docker = await dockerAvailable();
  const mode = docker ? "docker" : "process";
  const runner = new ConcurrencyLimitedRunner(docker ? new DockerSandboxRunner() : new ProcessSandboxRunner(), 2);
  const done = await runVerification(job, {
    runner,
    harnessPath,
    baseline: ledgerlyTarget(mode, "affected", docker ? 4201 : 24201),
    candidate: { kind: "fixed-build", target: ledgerlyTarget(mode, "fixed", docker ? 4201 : 24201) },
    securityEnvelope: demoCEnvelope(),
    regressionEnvelope: regressionEnvelope("fixed"),
  });
  await api("POST", `/v1/verifications/${id}/result`, { status: done.status, result: done.result ?? undefined, securityTestsPass: done.securityTestsPass ?? undefined, regressionTestsPass: done.regressionTestsPass ?? undefined, evidence: done.evidence, limitations: done.limitations });
  return done;
}
