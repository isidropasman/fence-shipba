import { VercelEnforcer } from "../src/index";
import { formatReport, isBroken } from "./shape";
import { VERCEL_ACTIVE_CONFIG_ENDPOINT, checkVercelActiveConfig, ownedRuleIndexes } from "./vercel-contract";

/** 0 contract holds · 1 contract broken · 2 could not run · 3 unknown fields only · 4 nothing to validate. */
export type CanaryExitCode = 0 | 1 | 2 | 3 | 4;

export interface CanaryOutcome {
  exitCode: CanaryExitCode;
  lines: string[];
}

const SENTINEL_POLICY = "immune-contract-sentinel";

export async function runVercelCanary(
  env: Readonly<Record<string, string | undefined>>,
  fetchImpl: typeof fetch,
): Promise<CanaryOutcome> {
  const token = env.VERCEL_TOKEN;
  const projectId = env.VERCEL_PROJECT_ID;
  const teamId = env.VERCEL_TEAM_ID;
  const lines: string[] = [];
  const finish = (exitCode: CanaryExitCode): CanaryOutcome => ({
    exitCode,
    lines: lines.map((line) => (token ? line.split(token).join("[redacted]") : line)),
  });
  if (!token || !projectId) {
    lines.push("vercel canary: VERCEL_TOKEN and VERCEL_PROJECT_ID are required (VERCEL_TEAM_ID for team projects)");
    return finish(2);
  }

  let recorded: { status: number; text: string } | undefined;
  let requests = 0;
  const recording: typeof fetch = async (input, init) => {
    requests += 1;
    const response = await fetchImpl(input, init);
    recorded = { status: response.status, text: await response.clone().text() };
    return response;
  };
  const status = await new VercelEnforcer({ token, projectId, teamId: teamId || undefined, fetch: recording }).getPolicyStatus(
    SENTINEL_POLICY,
  );

  if (recorded === undefined) {
    lines.push(`vercel canary: ${VERCEL_ACTIVE_CONFIG_ENDPOINT} -> no response (network error or timeout)`);
    return finish(2);
  }
  lines.push(`vercel canary: ${VERCEL_ACTIVE_CONFIG_ENDPOINT} -> HTTP ${recorded.status} (${requests} request)`);
  if (recorded.status === 404) {
    lines.push("INCONCLUSIVE: the project has no firewall configuration yet, there is no response shape to validate");
    return finish(4);
  }
  if (recorded.status < 200 || recorded.status > 299) {
    lines.push("COULD NOT RUN: check the token scope and the project and team ids");
    return finish(2);
  }
  let body: unknown;
  try {
    body = JSON.parse(recorded.text);
  } catch {
    lines.push("BROKEN: the response body is not JSON");
    return finish(1);
  }

  const report = checkVercelActiveConfig(body);
  const rejected = status.status === "unknown";
  const owned = ownedRuleIndexes(body).length;
  lines.push(
    rejected
      ? `parser: REJECTED by the config schema of src/index.ts (${status.error ?? "no detail"})`
      : `parser: accepted by the config schema of src/index.ts (${owned} rule(s) named immune-*)`,
  );
  lines.push(...formatReport(report));
  if (rejected || isBroken(report)) {
    lines.push("BROKEN: the response no longer matches what the adapter depends on");
    return finish(1);
  }
  if (report.unknown.length > 0) {
    lines.push(
      "UNKNOWN FIELDS: the parser still accepts the response; review them and extend contract/vercel-contract.ts. An unknown key inside conditionGroup or action of an immune-* rule makes that rule read as drifted",
    );
    return finish(3);
  }
  lines.push("OK: the response matches the contract");
  return finish(0);
}
