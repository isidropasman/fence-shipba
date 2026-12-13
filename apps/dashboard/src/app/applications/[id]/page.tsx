import type { Policy } from "@immune/policy-schema";
import type { Exposure } from "@immune/shared-types";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ActionButton } from "@/components/action-button";
import { adapterStatus } from "@/components/integration-list";
import { ProtectionFacts, protectionSummary } from "@/components/protection-facts";
import { Badge, Empty, Failure, Mono, PageHeader, Section, Time, agentTone, policyTone } from "@/components/ui";
import { cpGet, cpList, items } from "@/lib/cp";
import { fmtNum } from "@/lib/format";
import type { Agent, AppStatus, Application, Baseline, Deployment, Endpoint, Integrations, InventoryItem } from "@/lib/types";

export const metadata = { title: "Application" };

export default async function ApplicationPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const appRes = await cpGet<Application>(`/v1/applications/${id}`);
  if (!appRes.ok) {
    if (appRes.error.kind === "http" && appRes.error.status === 404) notFound();
    return <Failure failure={appRes.error} what="this application" />;
  }
  const app = appRes.value;
  const q = { applicationId: id };
  const [statusRes, agentsRes, deploymentsRes, endpointsRes, inventoryRes, exposuresRes, policiesRes, baselinesRes, integrationsRes] = await Promise.all([
    cpGet<AppStatus>(`/v1/applications/${id}/status`),
    cpList<Agent>("/v1/agents", q),
    cpList<Deployment>("/v1/deployments", q),
    cpList<Endpoint>("/v1/endpoints", q),
    cpList<InventoryItem>("/v1/inventory", q),
    cpList<Exposure>("/v1/exposures", q),
    cpList<Policy>("/v1/policies", q),
    cpList<Baseline>("/v1/baselines", q),
    cpGet<Integrations>("/v1/integrations"),
  ]);
  const status = statusRes.ok ? statusRes.value : null;
  const agents = items(agentsRes);
  const endpoints = items(endpointsRes);
  const inventory = items(inventoryRes);
  const active = items(policiesRes).filter((p) => p.status === "ENFORCING" || p.status === "SHADOW");
  const capabilities = [...new Set(agents.flatMap((a) => a.capabilities))].sort();
  const unsupported = [...new Set(agents.flatMap((a) => a.unsupported))].sort();
  const vulnerablePackages = new Set(items(exposuresRes).filter((e) => e.status === "open").map((e) => `${e.package}@${e.installedVersion}`));
  const approved = items(baselinesRes).find((b) => b.status === "approved");
  const summary = status ? protectionSummary(status) : null;

  return (
    <>
      <PageHeader
        crumbs={[{ href: "/applications", label: "Applications" }]}
        title={app.name}
        sub={<span className="row"><Mono dim>{app.id}</Mono><Badge>{app.environment}</Badge>{summary ? <Badge tone={summary.tone}>{summary.label}</Badge> : null}</span>}
        actions={
          <>
            <Link className="btn sm" href={`/applications/${id}/onboarding`}>Onboarding</Link>
            {app.protectionPaused ? <ActionButton small variant="primary" label="Resume protection" path={`/v1/applications/${id}/resume`} /> : <ActionButton small variant="danger" label="Pause protection" path={`/v1/applications/${id}/pause`} body={{ reason: "paused from dashboard" }} confirm="Pause protection? Agents switch to observe-only: nothing is blocked, including quarantines." />}
          </>
        }
      />

      {app.protectionPaused ? <div className="callout warn" style={{ marginBottom: 18 }}><h4>Protection is paused</h4><p>Agents are observe-only. Policies are still evaluated and recorded, but no response is changed.</p></div> : null}
      <Section title="Protection status">{status ? <ProtectionFacts status={status} /> : statusRes.ok ? null : <Failure failure={statusRes.error} what="protection status" />}</Section>

      <Section title="Runtime agents and instrumentation coverage" hint={`${agents.length} registered`}>
        {!agentsRes.ok ? <Failure failure={agentsRes.error} what="agents" /> : agents.length === 0 ? (
          <Empty compact title="No agent has registered" action={<Link className="btn sm primary" href={`/applications/${id}/onboarding`}>Install the agent</Link>}>Until an agent registers there is no inventory, no endpoint discovery and no enforcement.</Empty>
        ) : (
          <div className="stack">
            <div className="table-wrap">
              <table className="t">
                <thead><tr><th>Instance</th><th>Status</th><th>Runtime</th><th>Frameworks</th><th>Agent</th><th>Bundle</th><th className="num">Eval p50 · p99</th><th className="num">Queue · dropped</th><th>Last seen</th></tr></thead>
                <tbody>
                  {agents.map((a) => (
                    <tr key={a.id}>
                      <td><Mono>{a.instanceId}</Mono></td>
                      <td><Badge tone={agentTone(a.status)}>{a.status}</Badge></td>
                      <td className="mono small">{a.runtime.name} {a.runtime.version} · {a.runtime.platform}/{a.runtime.arch} · {a.moduleSystem}</td>
                      <td className="mono small">{a.frameworks.map((f) => `${f.name}${f.version ? `@${f.version}` : ""}`).join(", ") || <span className="faint">none detected</span>}</td>
                      <td className="mono small">{a.agentVersion}</td>
                      <td><Mono dim>rev {a.activeBundleRevision}</Mono>{a.bundleStale ? <> <Badge tone="warn">stale</Badge></> : null}</td>
                      <td className="num mono small">{a.evalP50Us === null ? "—" : `${Math.round(a.evalP50Us)}`} · {a.evalP99Us === null ? "—" : `${Math.round(a.evalP99Us)} µs`}</td>
                      <td className="num mono small">{a.queueDepth} · {a.droppedEventsTotal}</td>
                      <td><Time ms={a.lastSeenAt} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="grid g2">
              <div className="panel pad stack sm"><div className="faint small">Active capabilities</div><div className="row tight">{capabilities.length === 0 ? <span className="faint">none reported</span> : capabilities.map((c) => <Badge key={c} tone="ok" mono>{c}</Badge>)}</div></div>
              <div className="panel pad stack sm"><div className="faint small">Not supported in this runtime</div><div className="row tight">{unsupported.length === 0 ? <span className="faint">nothing reported as unsupported</span> : unsupported.map((c) => <Badge key={c} tone="warn" mono>{c}</Badge>)}</div></div>
            </div>
          </div>
        )}
      </Section>

      <Section title="Deployments" hint="Newest first">
        {!deploymentsRes.ok ? <Failure failure={deploymentsRes.error} what="deployments" /> : deploymentsRes.value.length === 0 ? <Empty compact title="No deployment seen">Deployments are recorded when an agent registers with a deployment id, app version or git commit.</Empty> : (
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Deployment</th><th>Version</th><th>Commit</th><th>Image</th><th className="num">Agents</th><th>First seen</th><th>Last seen</th></tr></thead>
              <tbody>
                {deploymentsRes.value.map((d) => (
                  <tr key={d.id}><td><Mono>{d.externalId}</Mono></td><td className="mono">{d.appVersion ?? "—"}</td><td className="mono dim">{d.gitCommit?.slice(0, 10) ?? "—"}</td><td className="mono dim small">{d.containerImage ?? "—"}</td><td className="num">{d.agentCount}</td><td><Time ms={d.firstSeenAt} /></td><td><Time ms={d.lastSeenAt} /></td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section title="Discovered endpoints" hint={`${endpoints.length} · most traffic first`}>
        {!endpointsRes.ok ? <Failure failure={endpointsRes.error} what="endpoints" /> : endpoints.length === 0 ? <Empty compact title="No endpoint discovered">Endpoints appear as the agent observes requests; none have been reported yet.</Empty> : (
          <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}>
            <table className="t">
              <thead><tr><th>Method</th><th>Route</th><th className="num">Hits</th><th>Sensitivity</th><th>State</th><th>Last seen</th></tr></thead>
              <tbody>
                {endpoints.map((e) => (
                  <tr key={e.id}><td className="mono">{e.method}</td><td className="mono">{e.route}</td><td className="num">{fmtNum(e.hits)}</td><td>{e.sensitivity ? <Badge tone={e.sensitivity === "critical" ? "danger" : e.sensitivity === "high" ? "warn" : "neutral"}>{e.sensitivity}</Badge> : <span className="faint">unknown</span>}</td><td>{e.quarantined ? <Badge tone="danger">quarantined · 503</Badge> : <span className="dim">serving</span>}</td><td><Time ms={e.lastSeenAt} /></td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <div className="grid g2">
        <Section title="Active policies" action={<Link className="btn sm ghost" href="/policies">All →</Link>}>
          {active.length === 0 ? <Empty compact title="No policy is active">Neither enforcing nor shadow.</Empty> : (
            <div className="table-wrap"><table className="t"><tbody>{active.map((p) => <tr key={p.id}><td><Badge tone={policyTone(p.status)} mono>{p.status}</Badge></td><td><Link className="link" href={`/policies/${p.id}`}>{p.title}</Link></td><td className="mono dim">{p.action.type}</td></tr>)}</tbody></table></div>
          )}
        </Section>
        <Section title="Behavioral profile" action={<Link className="btn sm ghost" href="/behavior">Behavior →</Link>}>
          <div className="panel pad">{approved ? <span>Approved baseline <Mono>rev {approved.revision}</Mono> · {Object.keys(approved.profile.cohorts).length} role cohorts · {fmtNum(approved.sessionCount)} sessions</span> : <span className="dim">No approved baseline. Session risk is not scored.</span>}</div>
        </Section>
      </div>

      <Section title="Existing WAF integration" action={<Link className="btn sm ghost" href="/integrations">Integrations →</Link>}>
        {!integrationsRes.ok ? <Failure failure={integrationsRes.error} what="integrations" /> : (
          <div className="panel pad row" style={{ gap: 24 }}>
            {(["cloudflare", "vercel"] as const).map((k) => { const s = adapterStatus(k, integrationsRes.value); return <span key={k} className="row tight"><strong>{k === "cloudflare" ? "Cloudflare WAF" : "Vercel Firewall"}</strong><Badge tone={s.tone}>{s.label}</Badge></span>; })}
            <span className="dim small">Without an external enforcer, every policy is enforced only inside the runtime agent.</span>
          </div>
        )}
      </Section>

      <Section title="Runtime inventory" hint={`${inventory.length} packages${inventory.length === 200 ? " (first 200)" : ""}`}>
        {!inventoryRes.ok ? <Failure failure={inventoryRes.error} what="inventory" /> : inventory.length === 0 ? <Empty compact title="No dependency inventory">The agent reports resolved packages on registration; a lockfile or SBOM can also be imported through the API.</Empty> : (
          <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}>
            <table className="t">
              <thead><tr><th>Package</th><th>Version</th><th>Source</th><th>Direct</th><th>Exposure</th></tr></thead>
              <tbody>
                {[...inventory].sort((a, b) => Number(vulnerablePackages.has(`${b.name}@${b.version}`)) - Number(vulnerablePackages.has(`${a.name}@${a.version}`))).map((d) => (
                  <tr key={d.id}><td className="mono">{d.name}</td><td className="mono">{d.version}</td><td><Badge tone={d.source === "runtime" ? "accent" : "neutral"}>{d.source}</Badge></td><td className="dim">{d.direct === null ? "unknown" : d.direct ? "direct" : "transitive"}</td><td>{vulnerablePackages.has(`${d.name}@${d.version}`) ? <Link href="/vulnerabilities"><Badge tone="danger">open exposure</Badge></Link> : <span className="faint">—</span>}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </>
  );
}
