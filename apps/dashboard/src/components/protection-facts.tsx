import type { ProtectionStatus } from "@immune/shared-types";
import { Dot } from "./ui";

const FACTS: { key: Exclude<keyof ProtectionStatus, "degraded">; name: string; on: string; off: string }[] = [
  { key: "installed", name: "Installed", on: "agent registered", off: "no agent has registered" },
  { key: "observing", name: "Observing", on: "telemetry arriving", off: "no recent telemetry" },
  { key: "learning", name: "Learning", on: "baseline in progress", off: "not learning" },
  { key: "globalRulesActive", name: "Verified global rules", on: "enforcing", off: "none enforcing" },
  { key: "behavioralRulesApproved", name: "Behavioral rules approved", on: "approved", off: "none approved" },
  { key: "behavioralEnforcementActive", name: "Behavioral enforcement", on: "active", off: "not active" },
  { key: "externalEnforcementConnected", name: "External enforcement", on: "WAF connected", off: "no WAF connected" },
  { key: "appCloneAvailable", name: "AppClone", on: "available", off: "not available" },
];

export function ProtectionFacts({ status }: { status: ProtectionStatus }) {
  return (
    <div className="stack sm">
      <div className="facts">
        {FACTS.map((f) => {
          const on = status[f.key];
          return (
            <div key={f.key} className={on ? "fact on" : "fact"}>
              <Dot tone="ok" off={!on} />
              <span className="name">{f.name}</span>
              <span className="state">{on ? f.on : f.off}</span>
            </div>
          );
        })}
      </div>
      {status.degraded.length > 0 ? (
        <div className="callout warn">
          <h4>Operating with degraded capabilities</h4>
          <ul className="plain">
            {status.degraded.map((d) => (
              <li key={d}>
                <span>{d}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

export function protectionSummary(status: ProtectionStatus & { protectionPaused?: boolean }): { label: string; tone: "ok" | "warn" | "danger" | "neutral" } {
  if (!status.installed) return { label: "Not installed", tone: "neutral" };
  if (status.protectionPaused) return { label: "Paused · observe only", tone: "warn" };
  if (status.degraded.length > 0) return { label: "Degraded", tone: "warn" };
  if (status.globalRulesActive || status.behavioralEnforcementActive) return { label: "Enforcing", tone: "ok" };
  if (status.observing) return { label: "Observed only", tone: "neutral" };
  return { label: "Installed · silent", tone: "warn" };
}
