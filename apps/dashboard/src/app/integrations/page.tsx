import Link from "next/link";
import { DatadogConnect } from "@/components/datadog-connect";
import { LogSourcesSection } from "@/components/firewall-demo-panels";
import { IntegrationList } from "@/components/integration-list";
import { getAppContext } from "@/lib/app-context";
import { Badge, Empty, Failure, Json, Mono, PageHeader, Section, Time } from "@/components/ui";
import { cpGet } from "@/lib/cp";
import { getEnv } from "@/lib/env";
import type { DatadogSourceView, Integrations, OutboxMessage } from "@/lib/types";

export const metadata = { title: "Integrations" };

export default async function IntegrationsPage() {
  const [stateRes, outboxRes, apps] = await Promise.all([cpGet<Integrations>("/v1/integrations"), cpGet<{ items: OutboxMessage[] }>("/v1/integrations/slack/local-outbox", { limit: 30 }), getAppContext()]);
  const app = apps.current;
  const sourcesRes = app ? await cpGet<{ items: DatadogSourceView[] }>("/v1/integrations/datadog/log-sources", { applicationId: app.id }) : null;
  return (
    <>
      <PageHeader title="Integrations" sub="Each integration shows whether it is talking to the real service or running on a local adapter. Local adapters capture output so flows can be exercised; they never reach the external system." />
      {!stateRes.ok ? <Failure failure={stateRes.error} what="integration status" /> : <IntegrationList state={stateRes.value} controlPlaneUrl={getEnv().controlPlaneUrl} />}

      <div className="panel" style={{ marginTop: 12 }}>
        <div className="panel-head"><div className="row"><h3>Datadog logs</h3>{sourcesRes?.ok && sourcesRes.value.items.length > 0 ? <Badge tone="ok">live · {sourcesRes.value.items.length} search{sourcesRes.value.items.length === 1 ? "" : "es"}</Badge> : <Badge>not configured</Badge>}{app ? <Badge mono>{app.name}</Badge> : null}</div></div>
        <div className="panel-body grid g2">
          <div className="stack sm">
            <div className="faint small">What it enables</div>
            <span>Pulls the application's HTTP logs from Datadog every few minutes so Fence learns normal traffic and proposes edge rules (country, network, user agent) from what it sees.</span>
            <span className="dim small">Per application: this connects the application selected in the sidebar. Fence only reads logs; it never writes to Datadog.</span>
            {sourcesRes?.ok ? <LogSourcesSection drains={[]} sources={sourcesRes.value.items} /> : sourcesRes ? <Failure failure={sourcesRes.error} what="Datadog log sources" /> : null}
          </div>
          <div className="stack sm">
            <div className="faint small">Exact permissions requested</div>
            <div><Badge mono>API key</Badge> <span className="dim">Identifies the Datadog organization.</span></div>
            <div><Badge mono>logs_read_data</Badge> <span className="faint small">read</span> <span className="dim">Scope for the application key: run the log search. Create the key with only this scope.</span></div>
            {app ? <DatadogConnect applicationId={app.id} applicationName={app.name} sources={sourcesRes?.ok ? sourcesRes.value.items.map((s) => ({ id: s.id, label: s.label })) : []} /> : <span className="faint">Create an application first.</span>}
          </div>
        </div>
      </div>

      <Section title="Slack local outbox" hint="Messages captured by the local adapter instead of being sent to Slack">
        {!outboxRes.ok ? <Failure failure={outboxRes.error} what="the Slack outbox" /> : !Array.isArray(outboxRes.value.items) || outboxRes.value.items.length === 0 ? (
          <Empty compact title="The outbox is empty">Messages appear here when an incident is raised or an approval is requested while Slack runs on the local adapter.</Empty>
        ) : (
          <div className="stack">
            {outboxRes.value.items.map((m) => (
              <div key={m.id} className="panel">
                <div className="panel-head">
                  <div className="row"><Mono>{m.channel}</Mono><span className="faint small"><Time ms={m.at} absolute /></span></div>
                  <div className="row tight">
                    {m.incidentId ? <Link className="btn sm ghost" href={`/incidents/${m.incidentId}`}>Incident →</Link> : null}
                    {m.approvalId ? <Link className="btn sm ghost" href="/policies?tab=queue">Approval →</Link> : null}
                  </div>
                </div>
                <div className="panel-body stack sm">
                  <span style={{ whiteSpace: "pre-wrap" }}>{m.text}</span>
                  {m.blocks.length > 0 ? <details><summary className="faint small" style={{ cursor: "pointer" }}>{m.blocks.length} Block Kit block(s)</summary><div style={{ marginTop: 8 }}><Json value={m.blocks} /></div></details> : null}
                </div>
              </div>
            ))}
          </div>
        )}
      </Section>
    </>
  );
}
