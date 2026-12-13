import type { Policy } from "@immune/policy-schema";
import type { Exposure, Incident } from "@immune/shared-types";
import Link from "next/link";
import { ProtectionFacts, protectionSummary } from "@/components/protection-facts";
import { Badge, Empty, Failure, Mono, PageHeader, Section, Stat, Time, agentTone, incidentTone, severityTone } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpGet, cpList, items } from "@/lib/cp";
import type { Agent, AppStatus, Approval, Baseline, Endpoint, QuarantineView } from "@/lib/types";

export const metadata = { title: "Overview" };
const CLOSED = new Set(["RESOLVED", "DISMISSED"]);

export default async function OverviewPage() {
  const ctx = await getAppContext();
  if (ctx.failure) {
    return (
      <>
        <PageHeader title="Overview" />
        <Failure failure={ctx.failure} what="applications" />
      </>
    );
  }
  if (ctx.applications.length === 0) {
    return (
      <>
        <PageHeader title="Overview" />
        <Empty title="No application is connected" action={<Link className="btn sm primary" href="/applications">Add an application</Link>}>
          Immune has nothing to observe yet. Create an application to get an install command; the overview fills in once its runtime agent registers.
        </Empty>
      </>
    );
  }
  const statuses = await Promise.all(ctx.applications.map((a) => cpGet<AppStatus>(`/v1/applications/${a.id}/status`)));
  const current = ctx.current ?? ctx.applications[0];
  if (!current) return null;
  const appId = current.id;
  const [agentsRes, incidentsRes, quarantinesRes, approvalsRes, exposuresRes, baselinesRes, policiesRes, endpointsRes] = await Promise.all([
    cpList<Agent>("/v1/agents", { applicationId: appId }),
    cpList<Incident>("/v1/incidents", { applicationId: appId }),
    cpList<QuarantineView>("/v1/quarantines", { applicationId: appId }),
    cpList<Approval>("/v1/approvals", { applicationId: appId, status: "pending" }),
    cpList<Exposure>("/v1/exposures", { applicationId: appId, status: "open" }),
    cpList<Baseline>("/v1/baselines", { applicationId: appId }),
    cpList<Policy>("/v1/policies", { applicationId: appId }),
    cpList<Endpoint>("/v1/endpoints", { applicationId: appId }),
  ]);
  const statusIdx = ctx.applications.findIndex((a) => a.id === appId);
  const statusRes = statuses[statusIdx];
  const status = statusRes?.ok ? statusRes.value : null;
  const agents = items(agentsRes);
  const openIncidents = items(incidentsRes).filter((i) => !CLOSED.has(i.state));
  const activeQuarantines = items(quarantinesRes).filter((q) => q.state !== "RESTORED");
  const quarantinedEndpoints = items(endpointsRes).filter((e) => e.quarantined);
  const baselines = items(baselinesRes);
  const approved = baselines.find((b) => b.status === "approved");
  const candidate = baselines.find((b) => b.status === "candidate");
  const policies = items(policiesRes);
  const summary = status ? protectionSummary(status) : null;
  const learning = approved ? `Approved baseline rev ${approved.revision}` : candidate ? `Candidate rev ${candidate.revision} awaiting promotion` : status?.learning ? "Collecting events" : "No baseline";

  return (
    <>
      <PageHeader
        title="Overview"
        sub={<span className="row"><strong style={{ color: "var(--text)" }}>{current.name}</strong><Mono dim>{current.environment}</Mono>{summary ? <Badge tone={summary.tone}>{summary.label}</Badge> : null}</span>}
        actions={<Link className="btn sm" href={`/applications/${appId}`}>Application detail</Link>}
      />

      {statusRes && !statusRes.ok ? <Failure failure={statusRes.error} what="protection status" /> : null}
      {status ? (
        <Section title="Protection status" hint="Independent facts — there is no single “protected” state">
          <ProtectionFacts status={status} />
        </Section>
      ) : null}

      <Section title="Right now">
        <div className="stats">
          <Stat label="Active incidents" value={incidentsRes.ok ? openIncidents.length : null} href="/incidents" tone={openIncidents.length > 0 ? "danger" : "neutral"} foot={openIncidents.length > 0 ? `${openIncidents.filter((i) => i.containmentStatus !== "contained").length} not contained` : "none open"} />
          <Stat label="Quarantined endpoints" value={endpointsRes.ok ? quarantinedEndpoints.length : null} href="/incidents" tone={quarantinedEndpoints.length > 0 ? "warn" : "neutral"} foot={`${activeQuarantines.length} active quarantine(s)`} />
          <Stat label="Pending approvals" value={approvalsRes.ok ? approvalsRes.value.length : null} href="/policies?tab=queue" tone={approvalsRes.ok && approvalsRes.value.length > 0 ? "warn" : "neutral"} foot="waiting on a person" />
          <Stat label="Enforcing policies" value={status ? status.enforcingPolicies : null} href="/policies?tab=active" foot={status ? `${status.shadowPolicies} in shadow · ${policies.filter((p) => p.status === "DRAFT").length} draft` : undefined} />
          <Stat label="Open exposures" value={exposuresRes.ok ? exposuresRes.value.length : null} href="/vulnerabilities" foot={exposuresRes.ok ? `${exposuresRes.value.filter((e) => e.presence === "runtime").length} confirmed at runtime` : undefined} />
          <Stat label="Live agents" value={status ? status.agents.live : null} href={`/applications/${appId}`} tone={status && status.agents.live === 0 ? "danger" : "neutral"} foot={status ? `${status.agents.stale} stale · ${status.agents.offline} offline` : undefined} />
        </div>
      </Section>

      <div className="grid g2">
        <Section title="Active incidents" action={<Link className="btn sm ghost" href="/incidents">All incidents →</Link>}>
          {openIncidents.length === 0 ? <Empty compact title="No open incidents">Nothing has been detected that needs attention.</Empty> : (
            <div className="table-wrap">
              <table className="t">
                <tbody>
                  {openIncidents.slice(0, 6).map((i) => (
                    <tr key={i.id}>
                      <td><Badge tone={severityTone(i.severity)}>{i.severity}</Badge></td>
                      <td><Link className="link primary" href={`/incidents/${i.id}`}>{i.title}</Link></td>
                      <td><Badge tone={incidentTone(i.state)} mono>{i.state}</Badge></td>
                      <td><Time ms={i.updatedAt} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Section>

        <Section title="Runtime agents" hint={status?.activeBundleRevision ? `desired bundle rev ${status.activeBundleRevision}` : undefined}>
          {!agentsRes.ok ? <Failure failure={agentsRes.error} what="agents" /> : agents.length === 0 ? (
            <Empty compact title="No agent has registered" action={<Link className="btn sm" href={`/applications/${appId}/onboarding`}>Install the agent</Link>}>The application is not observed. Install the runtime agent to start.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="t">
                <thead><tr><th>Instance</th><th>Status</th><th>Bundle</th><th className="num">Eval p99</th><th className="num">Dropped</th><th>Seen</th></tr></thead>
                <tbody>
                  {agents.slice(0, 6).map((a) => (
                    <tr key={a.id}>
                      <td><Mono>{a.instanceId.slice(0, 22)}</Mono></td>
                      <td><Badge tone={agentTone(a.status)}>{a.status}</Badge>{a.protectionPaused ? <> <Badge tone="warn">paused</Badge></> : null}</td>
                      <td><Mono dim>rev {a.activeBundleRevision}</Mono>{a.bundleStale ? <> <Badge tone="warn">stale</Badge></> : null}</td>
                      <td className="num">{a.evalP99Us === null ? <span className="faint">—</span> : `${Math.round(a.evalP99Us)} µs`}</td>
                      <td className="num">{a.droppedEventsTotal}</td>
                      <td><Time ms={a.lastSeenAt} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Section>
      </div>

      <div className="grid g2">
        <Section title="Behavioral learning">
          <div className="panel pad stack sm">
            <div className="row"><strong>{learning}</strong></div>
            {approved ? <span className="dim">{approved.sessionCount} sessions · {approved.eventCount} events · promoted <Time ms={approved.promotedAt} /></span> : <span className="dim">Session risk is not scored until a baseline is approved. Behavioral rules cannot match without one.</span>}
            <div><Link className="btn sm" href="/behavior">Open Behavior</Link></div>
          </div>
        </Section>
        <Section title="Relevant vulnerabilities" action={<Link className="btn sm ghost" href="/vulnerabilities">All →</Link>}>
          {!exposuresRes.ok ? <Failure failure={exposuresRes.error} what="exposures" /> : exposuresRes.value.length === 0 ? <Empty compact title="No open exposure">No known advisory matches this application’s inventory. This reflects ingested advisories only.</Empty> : (
            <div className="table-wrap">
              <table className="t">
                <tbody>
                  {exposuresRes.value.slice(0, 5).map((e) => (
                    <tr key={e.id}><td><Mono>{e.vulnerabilityId}</Mono></td><td><Mono dim>{e.package}@{e.installedVersion}</Mono></td><td><Badge mono>{e.mitigationClass}</Badge></td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Section>
      </div>

      {ctx.applications.length > 1 ? (
        <Section title="All applications">
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Application</th><th>Status</th><th>Agents live</th><th>Enforcing</th><th>Open incidents</th></tr></thead>
              <tbody>
                {ctx.applications.map((a, i) => {
                  const s = statuses[i];
                  const sum = s?.ok ? protectionSummary(s.value) : null;
                  return (
                    <tr key={a.id}>
                      <td><Link className="link primary" href={`/applications/${a.id}`}>{a.name}</Link> <Mono dim>{a.environment}</Mono></td>
                      <td>{sum ? <Badge tone={sum.tone}>{sum.label}</Badge> : <span className="faint">unavailable</span>}</td>
                      <td>{s?.ok ? s.value.agents.live : "—"}</td>
                      <td>{s?.ok ? s.value.enforcingPolicies : "—"}</td>
                      <td>{s?.ok ? s.value.openIncidents : "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Section>
      ) : null}
    </>
  );
}
