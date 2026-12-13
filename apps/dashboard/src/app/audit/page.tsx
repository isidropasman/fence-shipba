import type { AuditEvent } from "@immune/shared-types";
import { Badge, Empty, Failure, Mono, PageHeader, Time } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpList } from "@/lib/cp";

export const metadata = { title: "Audit Log" };

export default async function AuditPage({ searchParams }: { searchParams: Promise<{ action?: string; resourceType?: string; scope?: string }> }) {
  const sp = await searchParams;
  const ctx = await getAppContext();
  const scoped = sp.scope !== "org" && ctx.current !== null;
  const res = await cpList<AuditEvent>("/v1/audit", { applicationId: scoped ? ctx.current?.id : undefined, action: sp.action, resourceType: sp.resourceType });
  return (
    <>
      <PageHeader title="Audit Log" sub="Every authorization decision, approval, policy change and integration action — including the ones that were denied." />
      <form className="row" style={{ marginBottom: 14 }} method="get">
        <input className="input narrow" style={{ width: 220 }} name="action" placeholder="Filter by action" defaultValue={sp.action ?? ""} aria-label="Action" />
        <input className="input narrow" style={{ width: 180 }} name="resourceType" placeholder="Resource type" defaultValue={sp.resourceType ?? ""} aria-label="Resource type" />
        <select className="select narrow" name="scope" defaultValue={scoped ? "app" : "org"} aria-label="Scope">
          <option value="app">{ctx.current ? ctx.current.name : "Current application"}</option>
          <option value="org">Whole organization</option>
        </select>
        <button className="btn sm" type="submit">Apply</button>
      </form>
      {!res.ok ? <Failure failure={res.error} what="the audit log" /> : res.value.length === 0 ? <Empty title="No audit events match">Nothing has been recorded for this filter.</Empty> : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Outcome</th><th>Detail</th></tr></thead>
            <tbody>
              {res.value.map((e) => (
                <tr key={e.id}>
                  <td><Time ms={e.at} absolute /></td>
                  <td><Badge>{e.actorType}</Badge> <Mono dim>{e.actorId.slice(0, 18)}</Mono></td>
                  <td><Mono>{e.action}</Mono></td>
                  <td><Mono dim>{e.resourceType}/{e.resourceId.slice(0, 20)}</Mono></td>
                  <td><Badge tone={e.outcome === "success" ? "ok" : e.outcome === "denied" ? "warn" : "danger"}>{e.outcome}</Badge></td>
                  <td className="mono small dim" style={{ maxWidth: 360, overflowWrap: "anywhere" }}>{Object.keys(e.detail).length === 0 ? "—" : JSON.stringify(e.detail).slice(0, 180)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
