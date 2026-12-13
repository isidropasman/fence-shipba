import type { RestorationChecklist } from "@immune/shared-types";

export const CHECKLIST_ITEMS: { key: keyof RestorationChecklist; label: string; how: string }[] = [
  { key: "fixImplemented", label: "Fix implemented", how: "A code or configuration change addressing the root cause exists." },
  { key: "securityTestsPass", label: "Security tests pass", how: "Set by a completed verification job linked to this incident." },
  { key: "regressionTestsPass", label: "Regression tests pass", how: "Set by a completed verification job linked to this incident." },
  { key: "fixedVersionDeployed", label: "Fixed version deployed", how: "A deployment running the fixed version has been identified." },
  { key: "vulnerableInstancesDrained", label: "Vulnerable instances drained", how: "No live agent still reports the vulnerable deployment." },
  { key: "restorationAuthorized", label: "Restoration authorized", how: "A human approved the restoration request. A passed review date does not count." },
];

export function Checklist({ checklist }: { checklist: RestorationChecklist }) {
  const done = CHECKLIST_ITEMS.filter((i) => checklist[i.key]).length;
  return (
    <div className="stack sm">
      <div className="checklist">
        {CHECKLIST_ITEMS.map((item) => {
          const ok = checklist[item.key];
          return (
            <div key={item.key} className={ok ? "check done" : "check"}>
              <span className="mark">{ok ? "✓" : "○"}</span>
              <div>
                <div style={{ fontWeight: 500 }}>{item.label}</div>
                <div className="faint small">{item.how}</div>
              </div>
              <span className={ok ? "small" : "faint small"} style={ok ? { color: "var(--ok)" } : undefined}>{ok ? "met" : "not met"}</span>
            </div>
          );
        })}
      </div>
      <span className="faint small">{done} of 6 conditions met. All six are required before the endpoint can be restored.</span>
    </div>
  );
}
