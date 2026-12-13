import Link from "next/link";
import { CreateApplication } from "@/components/app-client";
import { protectionSummary } from "@/components/protection-facts";
import { Badge, Empty, Failure, Mono, PageHeader, Section, Time } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpGet } from "@/lib/cp";
import type { AppStatus } from "@/lib/types";

export const metadata = { title: "Applications" };

export default async function ApplicationsPage() {
  const ctx = await getAppContext();
  const statuses = await Promise.all(ctx.applications.map((a) => cpGet<AppStatus>(`/v1/applications/${a.id}/status`)));
  return (
    <>
      <PageHeader title="Applications" sub="Each application has its own agent key, policy bundle, baseline and authority matrix." />
      {ctx.failure ? <Failure failure={ctx.failure} what="applications" /> : ctx.applications.length === 0 ? (
        <Empty title="No applications yet">Create one below to get an install command for the runtime agent.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th>Application</th><th>Environment</th><th>State</th><th>Agents (live · stale · offline)</th><th>Bundle</th><th>Enforcing · shadow</th><th>Open incidents</th><th>Created</th><th /></tr></thead>
            <tbody>
              {ctx.applications.map((a, i) => {
                const s = statuses[i];
                const st = s?.ok ? s.value : null;
                const sum = st ? protectionSummary(st) : null;
                return (
                  <tr key={a.id}>
                    <td><Link className="link primary" href={`/applications/${a.id}`}>{a.name}</Link><div><Mono dim>{a.id}</Mono></div></td>
                    <td>{a.environment}</td>
                    <td>{sum ? <Badge tone={sum.tone}>{sum.label}</Badge> : <span className="faint">unavailable</span>}</td>
                    <td className="mono">{st ? `${st.agents.live} · ${st.agents.stale} · ${st.agents.offline}` : "—"}</td>
                    <td className="mono dim">{st?.activeBundleRevision ? `rev ${st.activeBundleRevision}` : "none"}</td>
                    <td className="mono">{st ? `${st.enforcingPolicies} · ${st.shadowPolicies}` : "—"}</td>
                    <td>{st ? st.openIncidents : "—"}</td>
                    <td><Time ms={a.createdAt} /></td>
                    <td><Link className="btn sm ghost" href={`/applications/${a.id}/onboarding`}>Onboarding →</Link></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {!ctx.failure ? <Section title="New application"><CreateApplication /></Section> : null}
    </>
  );
}
