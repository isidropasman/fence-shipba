import { fmtNum, fmtPct, fmtTime } from "@/lib/format";
import type { QualityReport } from "@/lib/types";
import { Badge } from "./ui";

export function QualityView({ report }: { report: QualityReport }) {
  const coverage = Object.entries(report.fieldCoverage).sort((a, b) => b[1] - a[1]);
  return (
    <div className="stack">
      <div className="row" style={{ gap: 20 }}>
        <span><strong>{fmtNum(report.accepted)}</strong> <span className="faint">accepted of {fmtNum(report.total)}</span></span>
        <span><strong style={report.rejected.length > 0 ? { color: "var(--warn)" } : undefined}>{fmtNum(report.rejected.length)}</strong> <span className="faint">rejected</span></span>
        <span><strong>{fmtNum(report.duplicates)}</strong> <span className="faint">duplicates dropped</span></span>
        {report.timeRange ? <span className="faint">{fmtTime(report.timeRange.start)} → {fmtTime(report.timeRange.end)}</span> : <span className="faint">no time range</span>}
      </div>
      <div className="grid g2">
        <div>
          <div className="faint small" style={{ marginBottom: 6 }}>Field coverage · share of accepted events carrying each field</div>
          {coverage.length === 0 ? <span className="faint">No coverage data.</span> : (
            <div className="stack sm">
              {coverage.map(([field, share]) => (
                <div key={field} className="row" style={{ gap: 10, flexWrap: "nowrap" }}>
                  <span className="mono" style={{ width: 170, flex: "none" }}>{field}</span>
                  <span className={share >= 0.8 ? "bar accent" : "bar"} style={{ flex: 1 }}><i style={{ width: fmtPct(Math.min(1, share)) }} /></span>
                  <span className="mono dim" style={{ width: 40, textAlign: "right" }}>{fmtPct(share)}</span>
                </div>
              ))}
            </div>
          )}
        </div>
        <div className="stack">
          <div>
            <div className="faint small" style={{ marginBottom: 6 }}>What this data can support</div>
            {report.capabilities.length === 0 ? <span className="faint">No behavioral capability can be supported by this data.</span> : <div className="row tight">{report.capabilities.map((c) => <Badge key={c} tone="ok">{c}</Badge>)}</div>}
          </div>
          {report.rejected.length > 0 ? (
            <div>
              <div className="faint small" style={{ marginBottom: 6 }}>First rejected rows</div>
              <div className="stack sm">{report.rejected.slice(0, 5).map((r) => <span key={`${r.row}${r.reason}`} className="small"><span className="mono dim">row {r.row}</span> {r.reason}</span>)}</div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
