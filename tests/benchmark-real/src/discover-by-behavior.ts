/**
 * The behavioral-discovery case: Fence is given a stream of origin logs and NO CVE, advisory or
 * signature for the attack. It profiles the request headers legitimate clients send, finds one that
 * essentially no client sends yet rides oversized bodies from a few IPs, and proposes a shadow rule for
 * it. That the discovered header happens to be CVE-2026-27979's `next-resume` is the point: a generic
 * managed WAF never authors this rule because the header looks valid; Fence authors it from behavior.
 */

import { type HeaderAnomalyFinding, type HeaderAnomalyResult, discoverHeaderAnomalies } from "@immune/traffic-funnel/header-anomaly";
import { type GeneratedStream, generateOriginLogStream } from "./origin-log-stream";

export interface DiscoveryOutcome {
  stream: GeneratedStream;
  result: HeaderAnomalyResult;
  discoveredAttackHeader: HeaderAnomalyFinding | null;
}

/** Runs the detector over a generated stream and isolates the finding for the stream's planted attack header. */
export function discoverByBehavior(seed = 1): DiscoveryOutcome {
  const stream = generateOriginLogStream({ seed });
  const result = discoverHeaderAnomalies(stream.requests);
  const discoveredAttackHeader =
    result.ok === true ? (result.value.findings.find((f) => f.header === stream.attackHeader) ?? null) : null;
  return { stream, result, discoveredAttackHeader };
}

export function renderDiscovery(outcome: DiscoveryOutcome): string {
  const lines: string[] = [];
  lines.push("# Fence discovers the gap by behavior — no CVE, no signature");
  lines.push("");
  lines.push(`Origin requests analyzed: ${outcome.stream.requests.length}`);
  lines.push(`Planted attack header (ground truth): ${outcome.stream.attackHeader} from ${outcome.stream.attackIps.length} IP(s)`);
  lines.push("");

  if (outcome.result.ok !== true) {
    lines.push(`Detector returned no findings: ${outcome.result.error}`);
    return `${lines.join("\n")}\n`;
  }

  const { findings, totalRequests, distinctIps } = outcome.result.value;
  lines.push(`Baseline: ${totalRequests} requests with known headers across ${distinctIps} distinct clients.`);
  lines.push(`Findings: ${findings.length}`);
  lines.push("");
  const f = outcome.discoveredAttackHeader;
  if (f === null) {
    lines.push("Fence did NOT surface the planted header — the behavioral signal was below threshold.");
    return `${lines.join("\n")}\n`;
  }

  lines.push(`## Discovered: \`${f.header}\` (confidence ${f.confidence.toFixed(2)}, action ${f.proposedRule.action})`);
  lines.push(f.why);
  lines.push("");
  lines.push(`- novelty: ${(f.novelty * 100).toFixed(1)}% of clients never send it`);
  lines.push(`- concentration: ${(f.concentration * 100).toFixed(0)}% of its requests from one IP`);
  const mb = f.medianBodyBytes;
  lines.push(`- median body on those requests: ${mb === null ? "unknown" : mb >= 1_000_000 ? `${(mb / 1_000_000).toFixed(1)} MB` : `${Math.round(mb / 1_000)} KB`} (normal traffic is mostly bodyless GETs)`);
  lines.push(`- 5xx rate on those requests: ${f.errorRate === null ? "unknown" : `${(f.errorRate * 100).toFixed(0)}%`}`);
  lines.push("");
  lines.push("## Proposed rule (born shadow, never auto-enforced)");
  lines.push(`- id: ${f.proposedRule.id}`);
  lines.push(`- category: ${f.proposedRule.category}`);
  lines.push(`- when: request carries header \`${f.proposedRule.when.header}\``);
  lines.push(`- action: ${f.proposedRule.action}`);
  lines.push(`- description: ${f.proposedRule.description}`);
  lines.push("");
  lines.push("This is the same header a managed WAF let reach the origin in the real bench run; here Fence");
  lines.push("proposes blocking it from traffic shape alone, with no prior knowledge of the vulnerability.");
  return `${lines.join("\n")}\n`;
}

async function main(): Promise<void> {
  const write = (line: string): void => void process.stdout.write(`${line}\n`);
  const seedArg = process.argv.indexOf("--seed");
  const seed = seedArg !== -1 ? Number(process.argv[seedArg + 1]) : 1;
  write(renderDiscovery(discoverByBehavior(seed)));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  void main();
}
