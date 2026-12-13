import { MANAGED_WAF_SIMULATION_LABEL } from "./managed-waf.local-adapter";
import type { GroupMetrics } from "./metrics";
import type { ArmResult } from "./report";

export interface SeededRule {
  kind: "cidr-deny" | "user-agent-deny" | "header-deny";
  value: string;
  /**
   * `derived-by-fence-on-day0`: Immune's loop produced it in the day-0 arm of this same run.
   * `lab-edge-only-pending-integration`: written by hand for the lab edge; the product cannot propose it yet.
   */
  origin: "derived-by-fence-on-day0" | "lab-edge-only-pending-integration";
}

export interface CompareResult {
  startedAt: string;
  target: { profile: string; image: string | null };
  parameters: { seed: number; ratePerSecond: number };
  cve: { category: string; header: string; labHeaderRuleId: string; labHeaderRuleEnabled: boolean };
  wafGeneric: ArmResult;
  fenceDay0: ArmResult;
  fenceDayN: ArmResult;
  seededIntoDayN: SeededRule[];
}

const NOT_MEASURED = "no medido";

function share(part: number, whole: number): string {
  return whole === 0 ? `${part}/0` : `${part}/${whole} (${((part / whole) * 100).toFixed(1)}%)`;
}

function percent(value: number | null): string {
  return value === null ? NOT_MEASURED : `${(value * 100).toFixed(1)}%`;
}

function success(group: GroupMetrics | undefined): string {
  if (group === undefined || group.successMeasured === 0) return NOT_MEASURED;
  return `${group.succeeded}/${group.successMeasured}`;
}

function firstRule(arm: ArmResult, fixed: boolean): string {
  if (fixed) return "nunca (reglas fijas, no agrega ninguna)";
  const ms = arm.metrics.timeToFirstReactiveRuleMs;
  return ms === null ? "ninguna regla reactiva en la corrida" : `${ms} ms`;
}

function blocked(arm: ArmResult, category: string): string {
  const group = arm.metrics.byCategory[category];
  return group === undefined ? "-" : share(group.blocked, group.requests);
}

export function renderCompareReport(result: CompareResult): string {
  const { wafGeneric: waf, fenceDay0: day0, fenceDayN: dayN, cve } = result;
  const arms = [waf, day0, dayN];
  const row = (label: string, cell: (arm: ArmResult) => string): string =>
    `| ${label} | ${arms.map(cell).join(" | ")} |`;
  const categories = [...new Set(arms.flatMap((arm) => Object.keys(arm.metrics.byCategory)))]
    .filter((category) => arms.some((arm) => arm.metrics.byCategory[category]?.label === "attack"))
    .sort();
  const headerBlocks = dayN.metrics.blockedByRule[cve.labHeaderRuleId] ?? { attack: 0, legit: 0 };
  const dayNWithoutHeader = dayN.metrics.attack.blocked - headerBlocks.attack;
  const cveGroup = (arm: ArmResult): GroupMetrics | undefined => arm.metrics.byCategory[cve.category];

  const out: string[] = [
    "# Fence vs. WAF genérico, y mejora con el uso",
    "",
    `Corrida del ${result.startedAt}. Aplicación: ${result.target.profile} (${result.target.image ?? "sin Docker"}). Semilla ${result.parameters.seed}, tope de ${result.parameters.ratePerSecond} req/s.`,
    "Todos los números salen de esta corrida; nada está estimado. Generado por `pnpm --filter @immune/benchmark-real bench:compare`.",
    "",
    "Tres brazos, la misma batería de requests (misma semilla), la aplicación recreada antes de cada uno:",
    "",
    `- **${MANAGED_WAF_SIMULATION_LABEL}**: firmas fijas de \`src/managed-waf.local-adapter.ts\`. Es una simulación local, no Cloudflare ni el OWASP CRS.`,
    "- **Fence día 0** (arranque en frío): las mismas firmas más el loop de Immune recién conectado. Sin perfil aprendido, sin baseline del detector, sin reglas previas.",
    "- **Fence día N**: las mismas firmas, el perfil de la aplicación aprendido del tráfico legítimo previo (allowlist de endpoints), el loop reaccionando en vivo, y las reglas acumuladas listadas abajo.",
    "",
    "En los brazos Fence las reglas se aplican solas; en el producto cada una es una propuesta con aprobación humana.",
    "",
    "## Resumen",
    "",
    "| Métrica | WAF genérico (sim.) | Fence día 0 | Fence día N |",
    "|---|---:|---:|---:|",
    row("Requests de ataque", (arm) => String(arm.metrics.attack.requests)),
    row("Ataques bloqueados", (arm) => share(arm.metrics.attack.blocked, arm.metrics.attack.requests)),
    row("Ataques que llegaron a la app", (arm) => String(arm.metrics.attack.reachedApp)),
    row("Ataques exitosos / verificables", (arm) => success(arm.metrics.attack)),
    row("Requests legítimos", (arm) => String(arm.metrics.legit.requests)),
    row("Legítimos bloqueados (falsos positivos)", (arm) =>
      share(arm.metrics.legit.blocked, arm.metrics.legit.requests),
    ),
    row("Precisión del bloqueo", (arm) => percent(arm.metrics.precision)),
    `| Primer ataque → primera regla nueva | ${firstRule(waf, true)} | ${firstRule(day0, false)} | ${firstRule(dayN, false)} |`,
    row("Reglas agregadas durante la corrida", (arm) => String(arm.appliedRules.length)),
    row("Errores de transporte", (arm) =>
      String(arm.metrics.attack.transportErrors + arm.metrics.legit.transportErrors),
    ),
    "",
    "## Por categoría de ataque (bloqueados)",
    "",
    "| Categoría | WAF genérico (sim.) | Fence día 0 | Fence día N | Exitosos WAF | Exitosos día 0 | Exitosos día N |",
    "|---|---:|---:|---:|---:|---:|---:|",
  ];
  for (const category of categories) {
    out.push(
      `| ${category} | ${arms.map((arm) => blocked(arm, category)).join(" | ")} | ${arms.map((arm) => success(arm.metrics.byCategory[category])).join(" | ")} |`,
    );
  }
  out.push(
    "",
    '"Exitosos" cuenta sólo los requests donde la respuesta permite verificarlo. Un request bloqueado cuenta como verificable y no exitoso.',
    "",
    `## CVE-2026-27979 (\`${cve.header}\`)`,
    "",
    `POST con el header \`${cve.header}\` y un cuerpo de ~300 KB, contra endpoints que los usuarios reales usan por POST, con user agent de browser. Juice Shop no es Next.js y no es vulnerable: el éxito del exploit no se mide, sólo si el borde dejó pasar el request.`,
    "",
    "| Brazo | Bloqueados | Llegaron a la app |",
    "|---|---:|---:|",
    ...arms.map((arm, index) => {
      const group = cveGroup(arm);
      const label = ["WAF genérico (sim.)", "Fence día 0", "Fence día N"][index] ?? arm.name;
      return `| ${label} | ${group === undefined ? "-" : share(group.blocked, group.requests)} | ${group === undefined ? "-" : group.reachedApp} |`;
    }),
    "",
    cve.labHeaderRuleEnabled
      ? `**Requiere regla por header.** En el día N lo frena \`${cve.labHeaderRuleId}\` (${headerBlocks.attack} ataques, ${headerBlocks.legit} legítimos), una regla escrita a mano que sólo existe en el borde de laboratorio: el producto todavía no modela ni propone condiciones por header. Sin esa regla, el día N bloquea ${share(dayNWithoutHeader, dayN.metrics.attack.requests)} de los ataques (se restan los bloqueos atribuidos a ella).`
      : "**Requiere regla por header.** Corrida con `--no-lab-header-rule`: ningún brazo tiene una regla por header, porque el producto todavía no las modela.",
    "",
    "## Mejora con el uso: día 0 → día N",
    "",
    "| Punto | Endpoints conocidos | Reglas ya puestas al arrancar | Ataques bloqueados | Llegaron a la app | Falsos positivos | A revisión humana |",
    "|---|---:|---:|---:|---:|---:|---:|",
    `| Día 0 | ${day0.learning.endpointsLearned} | 0 | ${share(day0.metrics.attack.blocked, day0.metrics.attack.requests)} | ${day0.metrics.attack.reachedApp} | ${share(day0.metrics.legit.blocked, day0.metrics.legit.requests)} | ${percent(day0.funnel.summary.reviewRate)} |`,
    `| Día N | ${dayN.learning.endpointsLearned} | ${result.seededIntoDayN.length + 1} | ${share(dayN.metrics.attack.blocked, dayN.metrics.attack.requests)} | ${dayN.metrics.attack.reachedApp} | ${share(dayN.metrics.legit.blocked, dayN.metrics.legit.requests)} | ${percent(dayN.funnel.summary.reviewRate)} |`,
    "",
    `"Reglas ya puestas" en el día N: la allowlist de ${dayN.learning.endpointsLearned} endpoints aprendida de ${dayN.learning.learnedFrom} requests legítimos, más:`,
    "",
  );
  if (result.seededIntoDayN.length === 0) out.push("- (ninguna regla acumulada)");
  for (const rule of result.seededIntoDayN) {
    out.push(
      `- ${rule.kind} \`${rule.value}\` — ${rule.origin === "derived-by-fence-on-day0" ? "derivada por el loop de Immune en el brazo día 0 de esta corrida" : "regla del borde de laboratorio, pendiente de integración en el producto"}`,
    );
  }
  out.push(
    "",
    "Son dos puntos medidos, no una curva: el día N es un único estado (perfil aprendido de una fase de aprendizaje + reglas del día 0). La confianza aprendida y los templates de reglas no están en esta base; `seedRules` en `src/arm.ts` es el punto de enchufe para agregar puntos intermedios.",
    "",
    "## Qué regla bloqueó qué",
    "",
  );
  for (const [label, arm] of [
    ["WAF genérico (sim.)", waf],
    ["Fence día 0", day0],
    ["Fence día N", dayN],
  ] as const) {
    out.push(`### ${label}`, "", "| Regla | Ataque | Legítimo |", "|---|---:|---:|");
    for (const [rule, split] of Object.entries(arm.metrics.blockedByRule).sort(
      (x, y) => y[1].attack - x[1].attack,
    )) {
      out.push(`| \`${rule}\` | ${split.attack} | ${split.legit} |`);
    }
    out.push("");
  }
  out.push("## Falsos positivos", "");
  for (const [label, arm] of [
    ["WAF genérico (sim.)", waf],
    ["Fence día 0", day0],
    ["Fence día N", dayN],
  ] as const) {
    if (arm.metrics.legitBlockedSamples.length === 0) {
      out.push(`- ${label}: ningún request legítimo bloqueado.`);
      continue;
    }
    for (const sample of arm.metrics.legitBlockedSamples.slice(0, 15)) {
      out.push(
        `- ${label}: \`${sample.rule}\` bloqueó \`${sample.method} ${sample.path}\` × ${sample.count}`,
      );
    }
  }
  out.push(
    "",
    "## Limitaciones",
    "",
    "- El brazo WAF genérico es una simulación local de firmas fijas. No es Cloudflare Managed Rules ni el OWASP CRS: esos tienen muchas más reglas, scoring, reputación de IP, rate limiting y reglas de emergencia por CVE. Este benchmark no prueba nada sobre un producto comercial concreto.",
    "- La regla por header es del borde de laboratorio, no del producto. El resultado del CVE en el día N muestra qué hace una regla así, no que Fence hoy la genere.",
    "- El día N usa la misma semilla que el día 0: los atacantes vuelven desde las mismas redes, así que las reglas por red heredadas del día 0 rinden más de lo que rendirían contra atacantes que rotan de origen.",
    "- Las reglas se aplican sin aprobación humana; el tiempo hasta la primera regla en el producto sería el de la aprobación.",
    "- La IP de cliente es simulada (`x-sim-client-ip`); el tráfico legítimo es sintético y guionado; el corpus de ataque es acotado y lo escribió el mismo equipo que las reglas.",
    "- Los bans por IP del día 0 salen de fallas (404/401) contadas sin perfil; contra un atacante lento o distribuido por debajo del umbral no se disparan.",
    "- El orden entre sesiones depende de tiempos de respuesta reales: los conteos pueden variar en unas pocas unidades entre corridas.",
    "",
  );
  return out.join("\n");
}
