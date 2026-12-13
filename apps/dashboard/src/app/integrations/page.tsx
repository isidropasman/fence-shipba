import Link from "next/link";
import { IntegrationList } from "@/components/integration-list";
import { Empty, Failure, Json, Mono, PageHeader, Section, Time } from "@/components/ui";
import { cpGet } from "@/lib/cp";
import type { Integrations, OutboxMessage } from "@/lib/types";

export const metadata = { title: "Integrations" };

export default async function IntegrationsPage() {
  const [stateRes, outboxRes] = await Promise.all([cpGet<Integrations>("/v1/integrations"), cpGet<{ items: OutboxMessage[] }>("/v1/integrations/slack/local-outbox", { limit: 30 })]);
  return (
    <>
      <PageHeader title="Integrations" sub="Each integration shows whether it is talking to the real service or running on a local adapter. Local adapters capture output so flows can be exercised; they never reach the external system." />
      {!stateRes.ok ? <Failure failure={stateRes.error} what="integration status" /> : <IntegrationList state={stateRes.value} />}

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
