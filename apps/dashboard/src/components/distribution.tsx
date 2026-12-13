import type { DistributionState } from "@immune/shared-types";
import type { BundleDetail, BundleSummary } from "@/lib/types";
import { Badge, Mono, Time, agentTone, distributionTone } from "./ui";

const STATE_HELP: Record<DistributionState, string> = {
  approved: "Bundle cut; no agent has fetched it.",
  distributed: "Served to agents; none confirmed receipt.",
  received: "Agents verified the signature; not active yet.",
  active: "Loaded into the evaluation path on every live agent.",
  "enforcement-verified": "Every live agent reported an enforced decision from it.",
  "propagation-incomplete": "Some live agents are active, others lag or rejected it.",
};

export function DistributionTrack({ bundle }: { bundle: BundleSummary }) {
  const d = bundle.distribution;
  return (
    <div className="stack sm">
      <div className="row">
        <span className="dim">Bundle</span>
        <Mono>rev {bundle.revision}</Mono>
        <Badge tone={distributionTone(d.state)} mono>{d.state}</Badge>
        <span className="faint small">{STATE_HELP[d.state]}</span>
      </div>
      <div className="row" style={{ gap: 18 }}>
        {(
          [
            ["live agents", d.liveAgents],
            ["distributed", d.distributed],
            ["received", d.received],
            ["active", d.active],
            ["enforcement verified", d.verified],
            ["rejected", d.rejected],
          ] as const
        ).map(([label, n]) => (
          <span key={label} className="small">
            <span className="mono" style={label === "rejected" && n > 0 ? { color: "var(--danger)" } : undefined}>{n}</span> <span className="faint">{label}</span>
          </span>
        ))}
      </div>
      {d.liveAgents === 0 ? <span className="small" style={{ color: "var(--warn)" }}>No live agent — this bundle is approved but protects nothing until an agent fetches it.</span> : null}
    </div>
  );
}

export function AgentDistributionTable({ bundle }: { bundle: BundleDetail }) {
  if (bundle.agents.length === 0) return <span className="faint">No agents are registered for this application.</span>;
  return (
    <table className="t">
      <thead><tr><th>Agent instance</th><th>Agent</th><th>Bundle state</th><th>Detail</th><th>At</th></tr></thead>
      <tbody>
        {bundle.agents.map((a) => (
          <tr key={a.agentId}>
            <td><Mono>{a.instanceId}</Mono></td>
            <td><Badge tone={agentTone(a.agentStatus)}>{a.agentStatus}</Badge></td>
            <td><Badge tone={distributionTone(a.status)} mono>{a.status}</Badge></td>
            <td className="dim">{a.reason ?? "—"}</td>
            <td><Time ms={a.at} /></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
