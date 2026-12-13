import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseCidr } from "@immune/log-drain/ip";
import { type ArmOptions, type ArmRun, runArm } from "./arm";
import { type CompareResult, type SeededRule, renderCompareReport } from "./compare-report";
import { composeDown, composeRecreate, waitForHttp } from "./docker";
import type { EdgeRuleSet } from "./edge-rules";
import { MANAGED_WAF_SIMULATION_RULES } from "./managed-waf.local-adapter";
import juiceShopProfile, { CVE_NEXT_RESUME_CATEGORY, CVE_NEXT_RESUME_HEADER } from "./profiles/juice-shop";
import type { ArmResult } from "./report";
import type { Result } from "./result";

const PACKAGE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const COMPOSE_FILE = resolve(PACKAGE_DIR, "docker-compose.yml");
const JUICE_SHOP_IMAGE = "bkimminich/juice-shop:v17.1.1";
const UPSTREAM = new URL("http://127.0.0.1:4701");
export const LAB_HEADER_RULE_ID = `lab.header:${CVE_NEXT_RESUME_HEADER.name}`;

interface Options {
  seed: number;
  ratePerSecond: number;
  port: number;
  docker: boolean;
  keepUp: boolean;
  /** Pending integration: the product has no header rules yet, so this one exists only in the lab edge. */
  labHeaderRule: boolean;
}

function say(line: string): void {
  process.stdout.write(`${line}\n`);
}

function parseOptions(argv: readonly string[]): Result<Options, string> {
  const options: Options = {
    seed: 20261213,
    ratePerSecond: 120,
    port: 4702,
    docker: true,
    keepUp: false,
    labHeaderRule: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--no-docker") options.docker = false;
    else if (flag === "--keep-up") options.keepUp = true;
    else if (flag === "--no-lab-header-rule") options.labHeaderRule = false;
    else if (flag === "--seed" || flag === "--rate" || flag === "--port") {
      i += 1;
      const parsed = Number(argv[i]);
      if (!Number.isInteger(parsed) || parsed <= 0)
        return { ok: false, error: `${flag} needs a positive integer` };
      if (flag === "--seed") options.seed = parsed;
      else if (flag === "--rate") options.ratePerSecond = parsed;
      else options.port = parsed;
    } else return { ok: false, error: `unknown argument ${flag}` };
  }
  return { ok: true, value: options };
}

type ArmSetup = Pick<ArmOptions, "enforce" | "coldStart" | "staticRules" | "seedRules">;

async function runCompareArm(
  name: ArmResult["name"],
  options: Options,
  runDir: string,
  setup: ArmSetup,
): Promise<Result<ArmRun, string>> {
  if (options.docker) {
    say(`[${name}] recreating the target container`);
    const recreated = await composeRecreate(COMPOSE_FILE);
    if (!recreated.ok) return { ok: false, error: `${recreated.error.command}: ${recreated.error.message}` };
  }
  const ready = await waitForHttp(UPSTREAM, 120_000);
  if (!ready.ok)
    return { ok: false, error: `target not ready at ${ready.error.url}: ${ready.error.lastError}` };
  const arm = await runArm({
    name,
    upstream: UPSTREAM,
    port: options.port,
    logPath: resolve(runDir, `${name}.access.ndjson`),
    profile: juiceShopProfile,
    seed: options.seed,
    ratePerSecond: options.ratePerSecond,
    tickMs: 250,
    settleMs: 500,
    say,
    ...setup,
  });
  if (!arm.ok) return arm;
  try {
    writeFileSync(resolve(runDir, `${name}.records.json`), JSON.stringify(arm.value.records));
  } catch (error) {
    return { ok: false, error: `writing records: ${error instanceof Error ? error.message : String(error)}` };
  }
  return arm;
}

/** Durable rules day 0 derived (network and user-agent denies). IP bans expire, so they are not carried. */
function carriedRules(day0: ArmRun): SeededRule[] {
  const carried: SeededRule[] = [];
  for (const rule of day0.result.appliedRules) {
    if (rule.kind === "cidr-deny" || rule.kind === "user-agent-deny") {
      carried.push({ kind: rule.kind, value: rule.value, origin: "derived-by-fence-on-day0" });
    }
  }
  return carried;
}

function seedInto(rules: EdgeRuleSet, seeded: readonly SeededRule[]): void {
  for (const rule of seeded) {
    if (rule.kind === "cidr-deny") {
      const cidr = parseCidr(rule.value);
      if (cidr !== undefined) rules.cidrs.push({ id: `immune.cidr:${rule.value}`, cidr });
    } else if (rule.kind === "user-agent-deny") {
      rules.userAgents.push({ id: `immune.user-agent:${rule.value}`, contains: rule.value });
    } else {
      rules.headers.push({ id: LAB_HEADER_RULE_ID, ...CVE_NEXT_RESUME_HEADER });
    }
  }
}

async function main(): Promise<Result<string, string>> {
  const parsed = parseOptions(process.argv.slice(2));
  if (!parsed.ok) return parsed;
  const options = parsed.value;
  const startedAt = new Date();
  const stamp = startedAt.toISOString().replace(/[:.]/g, "-");
  const runDir = resolve(PACKAGE_DIR, ".run", `compare-${stamp}`);
  const resultsDir = resolve(PACKAGE_DIR, "results");
  try {
    mkdirSync(runDir, { recursive: true });
    mkdirSync(resultsDir, { recursive: true });
  } catch (error) {
    return {
      ok: false,
      error: `creating output directories: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  const staticRules = MANAGED_WAF_SIMULATION_RULES;
  const waf = await runCompareArm("waf-generic", options, runDir, { enforce: false, staticRules });
  const day0 = waf.ok
    ? await runCompareArm("fence-day0", options, runDir, { enforce: true, coldStart: true, staticRules })
    : waf;
  const seeded: SeededRule[] = day0.ok ? carriedRules(day0.value) : [];
  if (options.labHeaderRule) {
    seeded.push({
      kind: "header-deny",
      value: `${CVE_NEXT_RESUME_HEADER.name}: ${CVE_NEXT_RESUME_HEADER.value}`,
      origin: "lab-edge-only-pending-integration",
    });
  }
  const dayN = day0.ok
    ? await runCompareArm("fence-dayN", options, runDir, {
        enforce: true,
        staticRules,
        seedRules: (rules) => seedInto(rules, seeded),
      })
    : day0;
  if (options.docker && !options.keepUp) {
    const down = await composeDown(COMPOSE_FILE);
    if (!down.ok) say(`warning: ${down.error.command}: ${down.error.message}`);
  }
  if (!waf.ok) return waf;
  if (!day0.ok) return day0;
  if (!dayN.ok) return dayN;

  const result: CompareResult = {
    startedAt: startedAt.toISOString(),
    target: { profile: juiceShopProfile.name, image: options.docker ? JUICE_SHOP_IMAGE : null },
    parameters: { seed: options.seed, ratePerSecond: options.ratePerSecond },
    cve: {
      category: CVE_NEXT_RESUME_CATEGORY,
      header: `${CVE_NEXT_RESUME_HEADER.name}: ${CVE_NEXT_RESUME_HEADER.value}`,
      labHeaderRuleId: LAB_HEADER_RULE_ID,
      labHeaderRuleEnabled: options.labHeaderRule,
    },
    wafGeneric: waf.value.result,
    fenceDay0: day0.value.result,
    fenceDayN: dayN.value.result,
    seededIntoDayN: seeded,
  };
  const resultPath = resolve(resultsDir, `compare-${stamp}.json`);
  const reportPath = resolve(PACKAGE_DIR, "REPORT-COMPARE.md");
  try {
    writeFileSync(resultPath, `${JSON.stringify(result, null, 2)}\n`);
    writeFileSync(reportPath, renderCompareReport(result));
  } catch (error) {
    return { ok: false, error: `writing results: ${error instanceof Error ? error.message : String(error)}` };
  }
  return { ok: true, value: `results: ${resultPath}\nreport:  ${reportPath}\nraw logs: ${runDir}` };
}

const outcome = await main();
if (outcome.ok) say(outcome.value);
else {
  process.stderr.write(`comparison failed: ${outcome.error}\n`);
  process.exitCode = 1;
}
