import { fileURLToPath } from "node:url";
import { VercelEnforcer } from "@immune/enforcer-vercel";
import { APP_MANIFEST } from "./app-manifest";
import { parseConfig } from "./config";
import { writeResults } from "./report";
import { derivePolicies } from "./rules";
import { rollbackPolicies, runBenchmark } from "./run";
import { resolveTarget } from "./traffic";

const out = (message: string) => process.stdout.write(`${message}\n`);
const percent = (value: number | null) => (value === null ? "n/a" : `${(value * 100).toFixed(1)}%`);

async function main(): Promise<number> {
  const env = process.env;
  const config = parseConfig(env);
  if (!config.ok) {
    out(config.error);
    return 2;
  }
  const token = env.VERCEL_TOKEN;
  const projectId = env.VERCEL_PROJECT_ID;
  if (!token || !projectId) {
    out("VERCEL_TOKEN and VERCEL_PROJECT_ID are required");
    return 2;
  }
  const enforcer = new VercelEnforcer({ token, projectId, teamId: env.VERCEL_TEAM_ID || undefined });

  if (process.argv.includes("--rollback-only")) {
    const derived = derivePolicies(APP_MANIFEST, { scannerUserAgents: config.value.scannerUserAgents });
    if (!derived.ok) {
      out(derived.error);
      return 1;
    }
    const entries = await rollbackPolicies(enforcer, derived.value, config.value.pollIntervalMs);
    for (const entry of entries) out(`${entry.id}: ${entry.status}${entry.error ? ` (${entry.error})` : ""}`);
    return entries.every((entry) => entry.rolledBack && entry.status === "absent") ? 0 : 1;
  }

  const target = resolveTarget(env);
  if (!target.ok) {
    out(target.error);
    return 2;
  }
  const run = await runBenchmark(config.value, { enforcer, target: target.value, fetch, onProgress: out });
  if (!run.ok) {
    out(`Benchmark failed at "${run.error.stage}": ${run.error.message}`);
    if (run.error.rollback && !run.error.rollback.clean) out("ROLLBACK NOT CLEAN: run bench:rollback and check the project's firewall rules");
    return 1;
  }
  const written = await writeResults(run.value, fileURLToPath(new URL("..", import.meta.url)));
  if (!written.ok) {
    out(written.error);
    return 1;
  }
  const { before, after } = run.value.arms;
  for (const [name, arm] of [["before", before], ["after", after]] as const)
    out(
      `${name}: attacks stopped ${arm.metrics.attack.edgeBlocked}/${arm.metrics.attack.total}, legit stopped ${arm.metrics.legit.edgeBlocked}/${arm.metrics.legit.total}, precision ${percent(arm.metrics.precision)}, recall ${percent(arm.metrics.recall)}`,
    );
  out(`results: ${written.value.json}`);
  out(`report: ${written.value.report}`);
  if (!run.value.rollback.clean) {
    out("ROLLBACK NOT CLEAN: run bench:rollback and check the project's firewall rules");
    return 1;
  }
  return 0;
}

process.exitCode = await main();
