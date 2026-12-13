import { CloudflareEnforcer } from "../src/index";
import {
  CLOUDFLARE_ENTRYPOINT_ENDPOINT,
  checkCloudflareEntrypoint,
  ownedRules,
  readCloudflarePolicyStatus,
} from "./cloudflare-contract";
import { formatReport, isBroken } from "./shape";

/** 0 contract holds · 1 contract broken · 2 could not run · 3 unknown fields only · 4 nothing to validate. */
export type CanaryExitCode = 0 | 1 | 2 | 3 | 4;

export interface CanaryOutcome {
  exitCode: CanaryExitCode;
  lines: string[];
}

const SENTINEL_POLICY = "contract-sentinel";

export async function runCloudflareCanary(
  env: Readonly<Record<string, string | undefined>>,
  fetchImpl: typeof fetch,
): Promise<CanaryOutcome> {
  const token = env.CLOUDFLARE_TOKEN || env.CLOUDFLARE_API_TOKEN;
  const zoneId = env.CLOUDFLARE_ZONE_ID;
  const lines: string[] = [];
  const finish = (exitCode: CanaryExitCode): CanaryOutcome => ({
    exitCode,
    lines: lines.map((line) => (token ? line.split(token).join("[redacted]") : line)),
  });
  if (!token || !zoneId) {
    lines.push("cloudflare canary: CLOUDFLARE_TOKEN (or CLOUDFLARE_API_TOKEN) and CLOUDFLARE_ZONE_ID are required");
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
  const status = await new CloudflareEnforcer({ token, zoneId, fetch: recording }).getPolicyStatus(SENTINEL_POLICY);

  if (recorded === undefined) {
    lines.push(`cloudflare canary: ${CLOUDFLARE_ENTRYPOINT_ENDPOINT} -> no response (network error or timeout)`);
    return finish(2);
  }
  lines.push(`cloudflare canary: ${CLOUDFLARE_ENTRYPOINT_ENDPOINT} -> HTTP ${recorded.status} (${requests} request)`);
  if (recorded.status === 404) {
    lines.push("INCONCLUSIVE: the zone has no custom firewall entry point ruleset, there is no response shape to validate");
    return finish(4);
  }
  if (recorded.status < 200 || recorded.status > 299) {
    lines.push("COULD NOT RUN: check the token permissions (Zone WAF Read) and the zone id");
    return finish(2);
  }
  let body: unknown;
  try {
    body = JSON.parse(recorded.text);
  } catch {
    lines.push("BROKEN: the response body is not JSON");
    return finish(1);
  }

  const report = checkCloudflareEntrypoint(body);
  const rejected = status.status === "unknown";
  lines.push(
    rejected
      ? `parser: REJECTED by the envelope or ruleset schema of src/index.ts (${status.error ?? "no detail"})`
      : "parser: accepted by the envelope and ruleset schemas of src/index.ts",
  );
  if (!rejected) {
    const counts = new Map<string, number>();
    for (const { policyId } of ownedRules(body)) {
      const state = (await readCloudflarePolicyStatus(body, policyId)).status;
      counts.set(state, (counts.get(state) ?? 0) + 1);
    }
    const summary = [...counts].map(([state, count]) => `${count} ${state}`).join(", ");
    lines.push(`rules with ref immune:*: ${summary || "none"} (replayed from the same response, no extra request)`);
  }
  lines.push(...formatReport(report));
  if (rejected || isBroken(report)) {
    lines.push("BROKEN: the response no longer matches what the adapter depends on");
    return finish(1);
  }
  if (report.unknown.length > 0) {
    lines.push(
      "UNKNOWN FIELDS: the parser still accepts the response; review them and extend contract/cloudflare-contract.ts. action_parameters on an immune:* rule makes that rule read as drifted",
    );
    return finish(3);
  }
  lines.push("OK: the response matches the contract");
  return finish(0);
}
