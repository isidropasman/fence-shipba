import type { Incident } from "@immune/shared-types";
import Link from "next/link";
import { NeedApp } from "@/components/need-app";
import { Badge, Empty, Failure, Mono, PageHeader, TabLinks, Time, containmentTone, incidentTone, severityTone } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpList } from "@/lib/cp";
import { fmtPct } from "@/lib/format";

export const metadata = { title: "Incidents" };
const CLOSED = new Set(["RESOLVED", "DISMISSED"]);

export default async function IncidentsPage({ searchParams }: { searchParams: Promise<{ tab?: string }> }) {
  const tab = (await searchParams).tab === "closed" ? "closed" : "open";
  const ctx = await getAppContext();
  if (!ctx.current) return <NeedApp ctx={ctx} />;
  const res = await cpList<Incident>("/v1/incidents", { applicationId: ctx.current.id });
  const all = res.ok ? res.value : [];
  const open = all.filter((i) => !CLOSED.has(i.state));
  const closed = all.filter((i) => CLOSED.has(i.state));
  const rows = tab === "open" ? open : closed;

  return (
    <>
      <PageHeader title="Incidents" sub="Each incident folds repeated signals into one record: what happened, what Immune did about it, and what is still unverified." />
      {!res.ok ? <Failure failure={res.error} what="incidents" /> : null}
      <TabLinks base="/incidents" current={tab} tabs={[{ key: "open", label: "Open", count: open.length }, { key: "closed", label: "Resolved & dismissed", count: closed.length }]} />
      {res.ok && rows.length === 0 ? (
        tab === "open" ? (
          <Empty title="No open incidents">
            Incidents are raised when an enforcing policy blocks a request or a session reaches high behavioral risk. With no enforcing policies and no approved baseline, nothing can raise one — check Policies and Behavior.
          </Empty>
        ) : (
          <Empty title="No resolved or dismissed incidents" />
        )
      ) : null}
      {rows.length > 0 ? (
        <div className="table-wrap">
          <table className="t">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Incident</th>
                <th>State</th>
                <th>Containment</th>
                <th>Source</th>
                <th className="num">Confidence</th>
                <th className="num">Signals</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((i) => (
                <tr key={i.id}>
                  <td><Badge tone={severityTone(i.severity)}>{i.severity}</Badge></td>
                  <td>
                    <Link className="link primary" href={`/incidents/${i.id}`}>{i.title}</Link>
                    <div className="faint small">
                      {i.affectedEndpoints.slice(0, 2).map((e) => `${e.method} ${e.route}`).join(" · ") || "no endpoint attributed"}
                      {i.affectedEndpoints.length > 2 ? ` · +${i.affectedEndpoints.length - 2}` : ""}
                    </div>
                  </td>
                  <td><Badge tone={incidentTone(i.state)} mono>{i.state}</Badge></td>
                  <td><Badge tone={containmentTone(i.containmentStatus)}>{i.containmentStatus}</Badge></td>
                  <td><Mono dim>{i.detectionSource}</Mono></td>
                  <td className="num">{fmtPct(i.confidence)}</td>
                  <td className="num">{i.signalCount}</td>
                  <td><Time ms={i.updatedAt} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}
