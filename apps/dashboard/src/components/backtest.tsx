import type { BacktestReport } from "@immune/policy-schema";
import { fmtNum, fmtPct, fmtTime } from "@/lib/format";

export function BacktestView({ report }: { report: BacktestReport }) {
  const rows: [string, string][] = [
    ["Events evaluated", fmtNum(report.eventsEvaluated)],
    ["Would have matched", fmtNum(report.matchedEvents)],
    ["Sessions affected", fmtNum(report.affectedSessions)],
    ["Users affected", fmtNum(report.affectedUsers)],
    ["Interventions", fmtNum(report.potentialInterventions)],
    ["Known-legitimate matches", fmtNum(report.confirmedLegitimateMatches)],
    ["Known-malicious matches", fmtNum(report.confirmedMaliciousMatches)],
    ["Unlabelled matches", fmtNum(report.unknownMatches)],
    ["Events missing required fields", fmtPct(report.missingDataRate, 1)],
  ];
  return (
    <div className="stack sm">
      <dl className="kv" style={{ gridTemplateColumns: "minmax(0,1fr) auto", gap: "3px 14px" }}>
        {rows.map(([k, v]) => (
          <div key={k} style={{ display: "contents" }}>
            <dt>{k}</dt>
            <dd className="mono" style={{ textAlign: "right" }}>{v}</dd>
          </div>
        ))}
      </dl>
      {report.windowStart && report.windowEnd ? <span className="faint small">Window {fmtTime(report.windowStart)} → {fmtTime(report.windowEnd)}</span> : null}
      {report.limitations.map((l) => (
        <span key={l} className="faint small">Limitation: {l}</span>
      ))}
    </div>
  );
}
