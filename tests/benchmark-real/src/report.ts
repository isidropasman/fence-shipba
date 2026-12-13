import type { AppProfile } from "@immune/traffic-funnel/profile";
import type { AppliedRule, LearningOutcome, UnappliedProposal } from "./immune-loop";
import type { ArmMetrics, FunnelByLabel, GroupMetrics } from "./metrics";

export interface ArmResult {
  name: "before" | "after" | "waf-generic" | "fence-day0" | "fence-dayN";
  learning: Omit<LearningOutcome, "profile"> & {
    endpointsLearned: number;
    legitBlockedWhileLearning: number;
  };
  metrics: ArmMetrics;
  funnel: FunnelByLabel;
  appliedRules: AppliedRule[];
  proposals: UnappliedProposal[];
  proxy: { requests: number; denied: number; upstreamErrors: number; logWriteErrors: number };
  invalidLogLines: number;
  measurementDurationMs: number;
}

export interface BenchResult {
  startedAt: string;
  target: { profile: string; upstream: string; image: string | null; restartedBetweenArms: boolean };
  parameters: {
    seed: number;
    ratePerSecond: number;
    ban: { maxFailures: number; windowMs: number; banMs: number };
    learner: { minResponses: number; minDistinctIps: number };
    detector: { windowMs: number; minBaselineWindows: number; minBaselineRequests: number };
  };
  before: ArmResult;
  after: ArmResult;
  learnedProfile: AppProfile;
  /** The "before" access log classified with the learned profile left as partial (not approved as complete). */
  partialProfileFunnel: FunnelByLabel;
}

const NOT_MEASURED = "no medido";

function percent(value: number | null): string {
  return value === null ? NOT_MEASURED : `${(value * 100).toFixed(1)}%`;
}

function share(part: number, whole: number): string {
  return whole === 0 ? `${part}/0` : `${part}/${whole} (${((part / whole) * 100).toFixed(1)}%)`;
}

function success(group: GroupMetrics | undefined): string {
  if (group === undefined || group.successMeasured === 0) return NOT_MEASURED;
  return `${group.succeeded}/${group.successMeasured}`;
}

function funnelTable(funnel: FunnelByLabel): string[] {
  const { summary } = funnel;
  const lines = ["| Piso | Resultado | Requests | Ataque | Legítimo |", "|---|---|---:|---:|---:|"];
  const rows = Object.entries(funnel.byOutcome).sort((a, b) => a[0].localeCompare(b[0]));
  for (const [outcome, split] of rows) {
    const [, stage, ...rest] = outcome.split(" ");
    lines.push(
      `| ${stage} | ${rest.join(" ")} | ${split.attack + split.legit} | ${split.attack} | ${split.legit} |`,
    );
  }
  lines.push(
    "",
    `Total clasificado: ${summary.total}. Piso 1 bloqueó ${summary.stage1.blocked}; piso 2 permitió ${summary.stage2.allowed} y marcó ${summary.stage2.flagged}; piso 3 mandó a revisión ${summary.stage3.review} (**${percent(summary.reviewRate)}**).${funnel.unmatched > 0 ? ` ${funnel.unmatched} requests del generador no tienen registro de acceso asociado.` : ""}`,
  );
  return lines;
}

export function renderReport(result: BenchResult): string {
  const { before, after } = result;
  const categories = [
    ...new Set([...Object.keys(before.metrics.byCategory), ...Object.keys(after.metrics.byCategory)]),
  ]
    .filter(
      (category) =>
        (before.metrics.byCategory[category] ?? after.metrics.byCategory[category])?.label === "attack",
    )
    .sort();
  const out: string[] = [];
  out.push(
    "# Benchmark real: protección genérica vs. reglas de Immune",
    "",
    `Corrida del ${result.startedAt}. Aplicación: ${result.target.profile} (${result.target.image ?? result.target.upstream}). Semilla ${result.parameters.seed}, tope de ${result.parameters.ratePerSecond} req/s.`,
    "Todos los números salen de esta corrida; nada está estimado. Generado por `pnpm --filter @immune/benchmark-real bench`.",
    "",
    "- **Antes**: el borde de laboratorio con el set genérico de `src/generic-rules.ts` (aproximación local, no un WAF comercial).",
    "- **Después**: el mismo set genérico más las reglas que Immune deriva de los logs (allowlist de endpoints aprendida, bans por IP, bloqueos por red o user agent). En esta corrida se aplican solas; en el producto cada una es una propuesta que pasa por aprobación humana.",
    "",
    "## Resumen",
    "",
    "| Métrica | Antes | Después |",
    "|---|---:|---:|",
    `| Requests de ataque | ${before.metrics.attack.requests} | ${after.metrics.attack.requests} |`,
    `| Ataques bloqueados (recall) | ${share(before.metrics.attack.blocked, before.metrics.attack.requests)} | ${share(after.metrics.attack.blocked, after.metrics.attack.requests)} |`,
    `| Ataques que llegaron a la app | ${before.metrics.attack.reachedApp} | ${after.metrics.attack.reachedApp} |`,
    `| Ataques exitosos / verificables | ${success(before.metrics.attack)} | ${success(after.metrics.attack)} |`,
    `| Requests legítimos | ${before.metrics.legit.requests} | ${after.metrics.legit.requests} |`,
    `| Legítimos bloqueados (falsos positivos) | ${share(before.metrics.legit.blocked, before.metrics.legit.requests)} | ${share(after.metrics.legit.blocked, after.metrics.legit.requests)} |`,
    `| Precisión del bloqueo | ${percent(before.metrics.precision)} | ${percent(after.metrics.precision)} |`,
    `| Primer ataque → primera regla reactiva | ${before.metrics.timeToFirstReactiveRuleMs === null ? "no aplica (reglas fijas)" : `${before.metrics.timeToFirstReactiveRuleMs} ms`} | ${after.metrics.timeToFirstReactiveRuleMs === null ? NOT_MEASURED : `${after.metrics.timeToFirstReactiveRuleMs} ms`} |`,
    `| Errores de transporte | ${before.metrics.attack.transportErrors + before.metrics.legit.transportErrors} | ${after.metrics.attack.transportErrors + after.metrics.legit.transportErrors} |`,
    "",
    "## Por categoría de ataque",
    "",
    "| Categoría | Bloqueados antes | Bloqueados después | Exitosos antes | Exitosos después |",
    "|---|---:|---:|---:|---:|",
  );
  for (const category of categories) {
    const b = before.metrics.byCategory[category];
    const a = after.metrics.byCategory[category];
    out.push(
      `| ${category} | ${b === undefined ? "-" : share(b.blocked, b.requests)} | ${a === undefined ? "-" : share(a.blocked, a.requests)} | ${success(b)} | ${success(a)} |`,
    );
  }
  out.push(
    "",
    '"Exitosos" cuenta sólo los requests donde la respuesta permite verificarlo (token devuelto, dato ajeno en la respuesta, archivo servido). Un request bloqueado cuenta como verificable y no exitoso.',
    "",
    "## Qué regla bloqueó qué (después)",
    "",
    "| Regla | Ataque | Legítimo |",
    "|---|---:|---:|",
  );
  for (const [rule, split] of Object.entries(after.metrics.blockedByRule).sort(
    (x, y) => y[1].attack - x[1].attack,
  )) {
    out.push(`| \`${rule}\` | ${split.attack} | ${split.legit} |`);
  }
  out.push("", "## Falsos positivos (después)", "");
  if (after.metrics.legitBlockedSamples.length === 0) out.push("Ningún request legítimo fue bloqueado.");
  else {
    out.push("| Regla | Request | Veces |", "|---|---|---:|");
    for (const sample of after.metrics.legitBlockedSamples.slice(0, 20)) {
      out.push(`| \`${sample.rule}\` | \`${sample.method} ${sample.path}\` | ${sample.count} |`);
    }
  }
  if (before.metrics.legitBlockedSamples.length > 0) {
    out.push("", "Antes:", "", "| Regla | Request | Veces |", "|---|---|---:|");
    for (const sample of before.metrics.legitBlockedSamples.slice(0, 20)) {
      out.push(`| \`${sample.rule}\` | \`${sample.method} ${sample.path}\` | ${sample.count} |`);
    }
  }

  const byKind = new Map<string, number>();
  for (const rule of after.appliedRules) byKind.set(rule.kind, (byKind.get(rule.kind) ?? 0) + 1);
  out.push(
    "",
    "## Reglas que generó Immune",
    "",
    `Aprendizaje: ${after.learning.learnedFrom} requests legítimos (${after.learning.skippedDeniedAtEdge} descartados por bloqueados en el borde, ${after.learning.skippedSignatureHit} por firma) → ${after.learning.endpointsLearned} endpoints conocidos.`,
    "",
    "| Tipo | Cantidad |",
    "|---|---:|",
    ...[...byKind].map(([kind, count]) => `| ${kind} | ${count} |`),
    "",
    `Propuestas del detector de \`@immune/log-drain\` que no se aplicaron: ${after.proposals.length}.`,
  );
  for (const proposal of after.proposals.slice(0, 10)) {
    out.push(
      `- ${proposal.kind} \`${proposal.value}\` (${proposal.rule}, sugerido: ${proposal.suggestedAction}): ${proposal.whyNotApplied}.`,
    );
  }
  out.push(
    "",
    "## Funnel de clasificación",
    "",
    "### Después (perfil aprendido aprobado como completo, clasificando el log en vivo)",
    "",
    ...funnelTable(after.funnel),
    "",
    "### Antes (mismo funnel, sólo observando)",
    "",
    ...funnelTable(before.funnel),
    "",
    "### Antes, con el perfil sin aprobar (cobertura parcial)",
    "",
    "Lo que el perfil no conoce y no devuelve 404 no se bloquea: va a revisión. Es el modo sin auto-aprobación.",
    "",
    ...funnelTable(result.partialProfileFunnel),
    "",
    "## Limitaciones",
    "",
    '- El brazo "antes" es un set chico de patrones fijos escrito para este benchmark. No es un WAF comercial ni el managed ruleset de Vercel o Cloudflare, que tienen muchas más reglas y señales; su resultado sería distinto.',
    "- El borde es un proxy local de laboratorio (`src/edge.local-adapter.ts`). Las reglas derivadas no se tradujeron ni se aplicaron en un Vercel Firewall o Cloudflare reales; en particular la allowlist de endpoints no está verificada como expresable ahí.",
    "- Las reglas se aplicaron sin aprobación humana. En el producto son propuestas; el tiempo hasta la primera regla sería el de la aprobación, no el medido acá.",
    "- La IP de cliente es simulada (`x-sim-client-ip`): no hay NAT compartido ni usuarios legítimos en la misma red que un atacante, así que el costo real de un ban por IP o por red está subestimado.",
    "- El tráfico legítimo es sintético: recorridos guionados por el perfil de tráfico, no usuarios reales. Las funciones poco usadas que quedaron fuera del perfil aprendido son la fuente de falsos positivos; con tráfico real la cola larga es más grande.",
    "- El corpus de ataque es acotado y lo escribió el mismo equipo que las reglas. No incluye evasión deliberada del set genérico ni ataques lentos y distribuidos por debajo del umbral de ban.",
    "- Autorización rota y lógica de negocio usan endpoints y métodos válidos con datos válidos: ninguna regla de borde las distingue. Sólo se frenan si la IP ya estaba baneada por otra cosa.",
    "- El éxito de XSS reflejado no se verifica (haría falta un browser); se reporta sólo si el request fue bloqueado.",
    "- Las ventanas del detector de `@immune/log-drain` se achicaron para una corrida de segundos (ver `BENCH_DETECTOR_CONFIG`); los umbrales de proporción son los de producción.",
    "- Un log drain real de Vercel no trae query string normalizada por `parseVercelLogDrain`, ni content-type ni tamaño del request: las firmas sobre query y las reglas de forma del piso 3 acá usan campos que hoy sólo ve el proxy de laboratorio.",
    "- El orden entre sesiones depende de tiempos de respuesta reales: el plan de requests es idéntico entre corridas, los conteos pueden variar en unas pocas unidades.",
    "",
  );
  return out.join("\n");
}
