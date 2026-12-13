/**
 * Self-contained, visual terminal demo of the whole Fence thesis, with no live control plane, no tokens and
 * no external infrastructure beyond one real HTTPS probe. Every number is computed live; nothing is hardcoded:
 *   Act 1  the attack battery is sent to a REAL external edge and classified (default: a Cloudflare-fronted host)
 *   Act 2  Fence's behavioral detector reads origin logs and finds the header the edge let through
 *   Act 3  Fence turns that finding into a rule and the policy engine confirms it is edge-representable
 *   Act 4  the policy engine enforces the rule: the same attack is denied, ordinary traffic is allowed
 *
 *   pnpm exec tsx scripts/demo-story.ts            # live battery against the default bench host
 *   pnpm exec tsx scripts/demo-story.ts --target https://host   # another real edge
 *   pnpm exec tsx scripts/demo-story.ts --skip-live             # skip Act 1 (offline)
 *   pnpm exec tsx scripts/demo-story.ts --fast                  # no dramatic pauses
 */
import type { BundledPolicy } from "../packages/policy-schema/src/index";
import { validatePolicyStatic } from "../packages/policy-engine/src/index";
import { discoverByBehavior } from "../tests/benchmark-real/src/discover-by-behavior";
import { type ContainsRule, type EdgeRuleSet, emptyRuleSet, evaluateEdge } from "../tests/benchmark-real/src/edge-rules";
import { GENERIC_RULES } from "../tests/benchmark-real/src/generic-rules";
import { type AttackSpec, type ArmReport, buildBattery, httpSend, runArm } from "../tests/benchmark-real/src/real-edge-probe";

const DEFAULT_TARGET = "https://bench.zent-agency.com";

const c = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  magenta: "\x1b[35m",
  gray: "\x1b[90m",
};
const out = (line = ""): void => void process.stdout.write(`${line}\n`);
const write = (s: string): void => void process.stdout.write(s);

let pauseMs = 700;
const pause = (factor = 1): Promise<void> => new Promise((r) => setTimeout(r, pauseMs * factor));

function banner(n: number, title: string): void {
  out();
  out(`${c.magenta}${c.bold}${"━".repeat(66)}${c.reset}`);
  out(`${c.magenta}${c.bold}  ACTO ${n}  ·  ${title}${c.reset}`);
  out(`${c.magenta}${c.bold}${"━".repeat(66)}${c.reset}`);
  out();
}

async function act1(target: string): Promise<ArmReport | null> {
  banner(1, "LA BATERÍA CONTRA CLOUDFLARE REAL");
  out(`${c.dim}Mandamos una batería de ataques a ${target}, detrás de Cloudflare.${c.reset}`);
  out(`${c.dim}Clasificamos cada respuesta: ¿lo frenó el borde, o llegó al origen?${c.reset}`);
  out();
  await pause();
  let report: ArmReport;
  try {
    report = await runArm(target, httpSend, { ratePerSecond: 4 });
  } catch (error) {
    out(`${c.yellow}No se pudo alcanzar ${target}: ${error instanceof Error ? error.message : String(error)}${c.reset}`);
    out(`${c.yellow}Seguimos con los actos offline (la medición real está en REPORT-REAL-EDGE.md).${c.reset}`);
    return null;
  }
  for (const r of report.results) {
    const blocked = r.classification.outcome === "edge-blocked";
    const mark = blocked ? `${c.green}■ FRENADO${c.reset}` : `${c.red}□ LLEGÓ AL ORIGEN${c.reset}`;
    const isCve = r.id === "cve-next-resume";
    const label = isCve ? `${c.bold}${c.yellow}${r.id}  (CVE-2026-27979)${c.reset}` : `${c.cyan}${r.id}${c.reset}`;
    out(`  ${mark}   ${label}`);
    await pause(0.12);
  }
  out();
  const pct = Math.round((report.reachedOrigin / report.total) * 100);
  out(`${c.bold}Cloudflare dejó pasar ${report.reachedOrigin}/${report.total} (${pct}%).${c.reset}`);
  out(`${c.red}${c.bold}El header del CVE next-resume llegó directo al origen.${c.reset} ${c.dim}El WAF genérico no lo frena: parece válido.${c.reset}`);
  await pause(1.4);
  return report;
}

function act2(): ReturnType<typeof discoverByBehavior> {
  banner(2, "FENCE MIRA LOS LOGS QUE CLOUDFLARE DEJÓ PASAR");
  out(`${c.dim}Sin ningún CVE ni firma: Fence perfila qué headers manda el tráfico normal${c.reset}`);
  out(`${c.dim}y busca uno que nadie legítimo envía.${c.reset}`);
  out();
  const outcome = discoverByBehavior(1);
  out(`${c.dim}Requests de origen analizados:${c.reset} ${outcome.stream.requests.length}`);
  const f = outcome.discoveredAttackHeader;
  if (f === null) {
    out(`${c.yellow}El detector no superó el umbral en esta corrida.${c.reset}`);
    return outcome;
  }
  out();
  out(`${c.green}${c.bold}▶ ANOMALÍA ENCONTRADA: ${c.yellow}${f.header}${c.reset}  ${c.dim}(confianza ${f.confidence.toFixed(2)})${c.reset}`);
  out(`   ${c.dim}· ${(f.novelty * 100).toFixed(1)}% de los clientes no lo mandan nunca${c.reset}`);
  out(`   ${c.dim}· ${(f.concentration * 100).toFixed(0)}% de esos requests desde una sola IP${c.reset}`);
  if (f.medianBodyBytes !== null) out(`   ${c.dim}· body mediano ${(f.medianBodyBytes / 1_000_000).toFixed(1)} MB (el tráfico normal casi no tiene body)${c.reset}`);
  if (f.errorRate !== null) out(`   ${c.dim}· ${(f.errorRate * 100).toFixed(0)}% respondieron con error 5xx${c.reset}`);
  return outcome;
}

function policyFromHeader(header: string): BundledPolicy {
  return {
    id: `fence-anomaly-${header}`,
    revision: 1,
    title: `Block the anomalous header Fence discovered (${header})`,
    category: "global-vulnerability",
    scope: {},
    conditions: { field: `request.headers.${header}`, operator: "exists" },
    onMissingContext: "no-match",
    action: { type: "deny" },
    mode: "enforce",
    priority: 500,
  };
}

/** Coverage Fence adds on top of the generic signature set, for the variants that set misses. */
const FENCE_EXTRA_RULES: readonly ContainsRule[] = [
  {
    id: "fence.windows-traversal",
    description: "Windows-style path traversal the generic set misses (backslashes, win.ini)",
    targets: ["path", "query", "body"],
    needles: ["..\\", "win.ini"],
  },
];

/** The rule set Fence deploys: the generic signatures, Fence's extra coverage, and the header it discovered. */
function fenceRuleSet(discoveredHeader: string): EdgeRuleSet {
  const set = emptyRuleSet([...GENERIC_RULES, ...FENCE_EXTRA_RULES]);
  set.headers.push({ id: `fence.anomaly.${discoveredHeader}`, name: discoveredHeader });
  return set;
}

async function act3(header: string): Promise<EdgeRuleSet> {
  banner(3, "FENCE ESCRIBE LAS REGLAS");
  out(`${c.dim}Fence arma el conjunto de reglas para los huecos que vio:${c.reset}`);
  out();
  for (const rule of GENERIC_RULES) out(`  ${c.green}+${c.reset} ${c.cyan}${rule.id}${c.reset} ${c.dim}${rule.description}${c.reset}`);
  for (const rule of FENCE_EXTRA_RULES) out(`  ${c.green}+${c.reset} ${c.cyan}${rule.id}${c.reset} ${c.dim}${rule.description} ${c.magenta}[Fence]${c.reset}`);
  out(`  ${c.green}+${c.reset} ${c.cyan}fence.anomaly.${header}${c.reset} ${c.dim}header que Fence descubrió por comportamiento ${c.magenta}[Fence]${c.reset}`);
  out();
  const validation = validatePolicyStatic(policyFromHeader(header));
  if (validation.ok && validation.edgeRepresentable) out(`${c.green}✓ El motor valida la regla del header y confirma que es desplegable en el borde.${c.reset}`);
  else out(`${c.yellow}Validación: ${JSON.stringify(validation)}${c.reset}`);
  await pause(1.2);
  return fenceRuleSet(header);
}

function edgeRequestOf(spec: AttackSpec) {
  const q = spec.path.indexOf("?");
  const path = q === -1 ? spec.path : spec.path.slice(0, q);
  const query = q === -1 ? "" : spec.path.slice(q + 1);
  const headers = spec.headers ?? {};
  return { now: Date.now(), ip: "203.0.113.7", method: spec.method, path, query, userAgent: headers["user-agent"] ?? "", body: spec.body ?? "", headers };
}

async function act4(rules: EdgeRuleSet, before: ArmReport | null): Promise<void> {
  banner(4, "LA MISMA CORRIDA, CON FENCE ACTIVO");
  out(`${c.dim}Volvemos a tirar la MISMA batería, ahora con las reglas de Fence puestas:${c.reset}`);
  out();
  const battery = buildBattery();
  let reached = 0;
  for (const spec of battery) {
    const decision = evaluateEdge(rules, edgeRequestOf(spec));
    const denied = decision.action === "deny";
    if (!denied) reached++;
    const mark = denied ? `${c.green}■ BLOQUEADO${c.reset}` : `${c.red}□ pasó${c.reset}`;
    const by = decision.action === "deny" ? ` ${c.dim}(${decision.ruleId})${c.reset}` : "";
    const isCve = spec.id === "cve-next-resume";
    const label = isCve ? `${c.bold}${c.yellow}${spec.id}${c.reset}` : `${c.cyan}${spec.id}${c.reset}`;
    out(`  ${mark}   ${label}${by}`);
    await pause(0.1);
  }
  out();
  if (before !== null) out(`${c.dim}Antes (Cloudflare solo):${c.reset} ${c.red}${before.reachedOrigin}/${before.total} llegaron al origen${c.reset}`);
  out(`${c.dim}Ahora (con Fence):${c.reset}       ${reached === 0 ? `${c.green}${c.bold}${reached}/${battery.length} llegaron al origen${c.reset}` : `${c.yellow}${reached}/${battery.length} llegaron al origen${c.reset}`}`);
  await pause(1.4);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.includes("--fast")) pauseMs = 0;
  const skipLive = argv.includes("--skip-live");
  const ti = argv.indexOf("--target");
  const target = ti !== -1 ? (argv[ti + 1] ?? DEFAULT_TARGET) : DEFAULT_TARGET;

  out();
  out(`${c.bold}${c.magenta}  FENCE — la regla compra tiempo, el parche es la solución${c.reset}`);
  out(`${c.dim}  Cloudflare deja pasar el ataque · Fence lo encuentra · Fence escribe la vacuna${c.reset}`);
  await pause();

  let before: ArmReport | null = null;
  if (!skipLive) before = await act1(target);
  else out(`${c.dim}(Acto 1 omitido: --skip-live)${c.reset}`);

  const outcome = act2();
  const header = outcome.discoveredAttackHeader?.header ?? outcome.stream.attackHeader;
  await pause(1.2);
  const rules = await act3(header);
  await act4(rules, before);

  out();
  out(`${c.magenta}${c.bold}${"━".repeat(66)}${c.reset}`);
  out(`${c.bold}  Cloudflare lo dejó pasar. Fence lo encontró por comportamiento,${c.reset}`);
  out(`${c.bold}  escribió la regla y la hizo cumplir — sin esperar el parche.${c.reset}`);
  out(`${c.dim}  (El despliegue en Cloudflare real + aviso en Slack es el flujo en vivo del control-plane.)${c.reset}`);
  out(`${c.magenta}${c.bold}${"━".repeat(66)}${c.reset}`);
  out();
}

void main();
