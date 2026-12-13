import { writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { buildBaseline } from "@immune/behavioral-engine";
import { createSessionRiskScorer } from "@immune/behavioral-engine/runtime";
import { generateDataset } from "../fixtures/behavior/generate";

export function measure() {
  const { events, labels, novel, split } = generateDataset();
  const train = events.filter((e) => e.timestamp < split);
  const test = events.filter((e) => e.timestamp >= split);
  const profile = buildBaseline(train);
  const scorer = createSessionRiskScorer(profile);
  const detections = new Set<string>();
  const naive = new Set<string>();
  const legitimate = new Set<string>();
  const malicious = new Set<string>();
  const windows = new Map<string, number[]>();
  for (const e of test) {
    const id = e.sessionId!;
    if (labels.get(id) === "legitimate") legitimate.add(id);
    if (labels.get(id) === "malicious") malicious.add(id);
    if (scorer.observe(e).level === "high") detections.add(id);
    const times = (windows.get(id) ?? []).filter((t) => e.timestamp - t < 60000);
    times.push(e.timestamp);
    windows.set(id, times);
    if (times.length > 15) naive.add(id);
  }
  function count(set: Set<string>, flags: Set<string>) {
    return [...set].filter((id) => flags.has(id)).length;
  }
  function metrics(flags: Set<string>) {
    return {
      detected: count(malicious, flags),
      falsePositives: count(legitimate, flags),
      novelFalsePositives: count(novel, flags),
    };
  }
  return {
    train: train.length,
    test: test.length,
    trainSessions: profile.application.sessions,
    malicious: malicious.size,
    legitimate: legitimate.size,
    novel: novel.size,
    scorer: metrics(detections),
    naive: metrics(naive),
  };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const data = measure();
  const rate = (n: number, d: number) => `${n}/${d} (${((100 * n) / d).toFixed(2)}%)`;
  function row(name: string, m: typeof data.scorer) {
    return `| ${name} | ${rate(m.detected, data.malicious)} | ${rate(m.falsePositives, data.legitimate)} | ${rate(m.novelFalsePositives, data.novel)} |`;
  }
  const report = `# Behavioral evaluation

Run \`pnpm --filter @immune/behavioral evaluate\` to regenerate this report. The generator uses seed 817 and 30 days of synthetic SaaS traffic.

Training covers Jan 1–23, 2026 UTC (${data.train} events, ${data.trainSessions} sessions). The holdout covers Jan 24–30 (${data.test} events). Each session counts once if it crosses the threshold at any event. Novel legitimate sessions include an invoice preview introduced in the holdout.

| Detector | Malicious sessions detected | Legitimate sessions flagged | Novel legitimate sessions flagged |
| --- | ---: | ---: | ---: |
${row("High session risk", data.scorer)}
${row("Over 15 requests in 60 seconds", data.naive)}

The global rate threshold includes service traffic. The scorer uses role and actor cohorts. The malicious sample models rapid enumeration and export by accountants, often outside normal hours. Results measure this synthetic scenario only. Slow attacks, other occupations and real production traffic require separate evaluation.
`;
  writeFileSync(new URL("RESULTS.md", import.meta.url), report);
  process.stdout.write(report);
}
