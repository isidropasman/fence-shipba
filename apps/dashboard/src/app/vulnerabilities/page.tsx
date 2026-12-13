import type { Exposure, Vulnerability } from "@immune/shared-types";
import Link from "next/link";
import { ActionButton } from "@/components/action-button";
import { Badge, Empty, Failure, Mono, PageHeader, Section, TabLinks, Time, type Tone, severityTone } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpList, items } from "@/lib/cp";
import { fmtPct } from "@/lib/format";

export const metadata = { title: "Vulnerabilities" };

const REACH_TONE: Record<Exposure["reachability"], Tone> = { reachable: "danger", "likely-reachable": "warn", unknown: "neutral", "likely-unreachable": "neutral" };

export default async function VulnerabilitiesPage({ searchParams }: { searchParams: Promise<{ tab?: string; q?: string }> }) {
  const sp = await searchParams;
  const tab = sp.tab === "advisories" || sp.q ? "advisories" : "exposures";
  const ctx = await getAppContext();
  const appId = ctx.current?.id;
  const [exposuresRes, vulnsRes] = await Promise.all([
    appId ? cpList<Exposure>("/v1/exposures", { applicationId: appId }) : null,
    cpList<Vulnerability>("/v1/vulnerabilities", { q: sp.q }),
  ]);
  const exposures = exposuresRes ? items(exposuresRes) : [];
  const vulns = items(vulnsRes);
  const byId = new Map(vulns.map((v) => [v.id, v]));

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        sub="Advisories are global; exposures are where an advisory meets this application’s inventory. Reachability and mitigation are reported as assessed — unknown stays unknown."
        actions={<ActionButton label="Replay fixture advisories" path="/v1/vulnerabilities/ingest" body={{ source: "fixture" }} doneNote="Fixture advisories ingested (labelled replayed)." />}
      />
      <TabLinks base="/vulnerabilities" current={tab} tabs={[{ key: "exposures", label: "Exposures", count: exposures.length }, { key: "advisories", label: "Advisories", count: vulns.length }]} />

      {tab === "exposures" ? (
        exposuresRes && !exposuresRes.ok ? <Failure failure={exposuresRes.error} what="exposures" /> : exposures.length === 0 ? (
          <Empty title="No exposures for this application">
            An exposure is created when an ingested advisory matches a dependency in the inventory. Either no advisory matches, no advisories have been ingested, or the agent has not reported its dependencies yet.
          </Empty>
        ) : (
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Advisory</th><th>Package</th><th>Fixed in</th><th>Presence</th><th>Reachability</th><th>Mitigation class</th><th>Status</th><th /></tr></thead>
              <tbody>
                {exposures.map((e) => {
                  const v = byId.get(e.vulnerabilityId);
                  return (
                    <tr key={e.id}>
                      <td>
                        <div className="row tight"><Mono>{e.vulnerabilityId}</Mono>{v?.replayed ? <Badge tone="warn">replayed</Badge> : null}{v?.knownExploited ? <Badge tone="danger">known exploited</Badge> : null}</div>
                        <div className="faint small" style={{ maxWidth: 340 }}>{v?.summary ?? "advisory details not loaded"}</div>
                      </td>
                      <td><Mono>{e.package}@{e.installedVersion}</Mono></td>
                      <td>{e.fixedVersion ? <Mono>{e.fixedVersion}</Mono> : <span className="faint">no fix known</span>}</td>
                      <td><Badge tone={e.presence === "runtime" ? "accent" : "neutral"}>{e.presence === "runtime" ? "runtime · loaded" : `${e.presence} only`}</Badge></td>
                      <td>
                        <Badge tone={REACH_TONE[e.reachability]} mono>{e.reachability}</Badge>
                        {e.reachabilityEvidence.slice(0, 2).map((r) => <div key={r} className="faint small" style={{ maxWidth: 260 }}>{r}</div>)}
                      </td>
                      <td><Badge mono>{e.mitigationClass}</Badge></td>
                      <td><Badge tone={e.status === "open" ? "warn" : e.status === "fixed" || e.status === "mitigated" ? "ok" : "neutral"}>{e.status}</Badge><div className="faint small"><Time ms={e.updatedAt} /></div></td>
                      <td>
                        {e.proposedPolicyId ? <Link className="btn sm" href={`/policies/${e.proposedPolicyId}`}>Proposed policy →</Link> : e.status === "open" ? <ActionButton small label="Propose mitigation" path={`/v1/exposures/${e.id}/propose-mitigation`} doneNote="Classified — a draft is created only when a verified template exists." /> : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )
      ) : !vulnsRes.ok ? <Failure failure={vulnsRes.error} what="advisories" /> : vulns.length === 0 ? (
        <Empty title="No advisories ingested">Advisory sources (OSV, GHSA, NVD, KEV, EPSS) are pulled by the worker. For the demo, replay the fixture advisories — they are labelled as replayed, not as live discoveries.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th>Advisory</th><th>Severity</th><th className="num">CVSS</th><th className="num">EPSS</th><th>Affected</th><th>Mitigations on record</th><th>Sources</th><th>Modified</th></tr></thead>
            <tbody>
              {vulns.map((v) => (
                <tr key={v.id}>
                  <td>
                    <div className="row tight"><Mono>{v.id}</Mono>{v.replayed ? <Badge tone="warn">replayed advisory</Badge> : null}{v.knownExploited ? <Badge tone="danger">known exploited</Badge> : null}</div>
                    <div className="dim small" style={{ maxWidth: 380 }}>{v.summary}</div>
                    {v.aliases.length > 0 ? <div className="faint small mono">{v.aliases.slice(0, 3).join(" · ")}</div> : null}
                  </td>
                  <td>{v.severity ? <Badge tone={severityTone(v.severity)}>{v.severity}</Badge> : <span className="faint">unknown</span>}</td>
                  <td className="num">{v.cvss ?? <span className="faint">—</span>}</td>
                  <td className="num">{v.epss === undefined ? <span className="faint">—</span> : fmtPct(v.epss, 1)}</td>
                  <td className="mono small">{v.affected.slice(0, 2).map((a) => <div key={a.package}>{a.package} {a.ranges.map((r) => `≥${r.introduced}${r.fixed ? ` <${r.fixed}` : ""}`).join(", ")}</div>)}</td>
                  <td>{v.mitigations.length === 0 ? <span className="faint">none</span> : v.mitigations.map((m) => <div key={m.class}><Badge mono>{m.class}</Badge></div>)}</td>
                  <td className="small dim">{[...new Set(v.sources.map((s) => s.source))].join(", ")}</td>
                  <td><Time ms={v.modifiedAt} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {tab === "exposures" && !appId ? <Section title=""><Empty compact title="No application selected" /></Section> : null}
    </>
  );
}
