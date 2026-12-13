import type { BehaviorProfile, CohortProfile, Policy } from "@immune/policy-schema";
import Link from "next/link";
import { ActionButton } from "@/components/action-button";
import { LogImport } from "@/components/log-import";
import { NeedApp } from "@/components/need-app";
import { QualityView } from "@/components/quality";
import { Badge, Empty, Failure, Json, Mono, PageHeader, Section, Time, type Tone } from "@/components/ui";
import { WorkflowGraph } from "@/components/workflow-graph";
import { getAppContext } from "@/lib/app-context";
import { cpGet, cpJson, cpList, items } from "@/lib/cp";
import { fmtNum, fmtPct } from "@/lib/format";
import type { Baseline, BehaviorQuality, SessionAnomaly, WorkflowsResponse } from "@/lib/types";

export const metadata = { title: "Behavior" };

const BASELINE_TONE: Record<Baseline["status"], Tone> = { candidate: "warn", approved: "ok", superseded: "neutral", "rolled-back": "neutral" };

function cohortRows(profile: BehaviorProfile): [string, CohortProfile][] {
  return [["application (all actors)", profile.application], ...Object.entries(profile.cohorts).sort((a, b) => b[1].sessions - a[1].sessions)];
}

function fix(n: number): string {
  return Number.isInteger(n) ? String(n) : n.toFixed(2);
}

function Delta({ from, to }: { from: number; to: number }) {
  if (from === to) return <span className="faint">unchanged</span>;
  const pct = from === 0 ? null : (to - from) / from;
  return <span style={{ color: "var(--warn)" }}>{fix(from)} → {fix(to)}{pct === null ? "" : ` (${pct > 0 ? "+" : ""}${fmtPct(pct)})`}</span>;
}

export default async function BehaviorPage() {
  const ctx = await getAppContext();
  if (!ctx.current) return <NeedApp ctx={ctx} />;
  const appId = ctx.current.id;
  const [qualityRes, workflowsRes, baselinesRes, anomaliesRes, draftsRes] = await Promise.all([
    cpGet<BehaviorQuality>("/v1/behavior/quality", { applicationId: appId }),
    cpGet<WorkflowsResponse>("/v1/workflows", { applicationId: appId }),
    cpList<Baseline>("/v1/baselines", { applicationId: appId }),
    cpList<SessionAnomaly>("/v1/behavior/sessions/anomalies", { applicationId: appId }),
    cpList<Policy>("/v1/policies", { applicationId: appId, category: "behavioral" }),
  ]);
  const baselines = items(baselinesRes);
  const approved = baselines.find((b) => b.status === "approved");
  const candidate = baselines.find((b) => b.status === "candidate");
  const reference = approved ?? candidate;
  const compareRes = approved && candidate ? await cpJson<{ report: unknown }>("/v1/baselines/compare", { method: "POST", body: { baseId: approved.id, candidateId: candidate.id } }) : null;
  const model = workflowsRes.ok ? workflowsRes.value.model : null;
  const quality = qualityRes.ok ? qualityRes.value : null;
  const latestImport = quality?.imports[0];
  const candidates = items(draftsRes).filter((p) => p.status === "DRAFT" || p.status === "VALIDATED" || p.status === "PENDING_APPROVAL");

  return (
    <>
      <PageHeader
        title="Behavior"
        sub="What Immune has learned about how this application is normally used, the evidence behind it, and what it would treat as unusual. Nothing here is enforced until a baseline and its rules are approved."
        actions={<ActionButton label="Build candidate baseline" path="/v1/baselines/build" body={{ applicationId: appId }} doneNote="Candidate built — compare it below before promoting." />}
      />

      <Section title="Workflow graph" hint={workflowsRes.ok ? `${fmtNum(workflowsRes.value.eventCount)} events analyzed` : undefined}>
        {!workflowsRes.ok ? <Failure failure={workflowsRes.error} what="workflows" /> : !model || model.nodes.length === 0 ? (
          <Empty title="No workflow has been discovered yet">
            The graph is computed from real events. Either no events are stored for this application or the behavioral engine is not loaded in the control plane. Import historical logs below, or let the runtime agent collect traffic.
          </Empty>
        ) : (
          <WorkflowGraph model={model} />
        )}
      </Section>

      {model && model.frequentSequences.length > 0 ? (
        <Section title="Major workflows" hint="Most frequent multi-step sequences across sessions">
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Sequence</th><th className="num">Occurrences</th></tr></thead>
              <tbody>
                {model.frequentSequences.slice(0, 8).map((s) => (
                  <tr key={JSON.stringify(s.steps)}>
                    <td className="mono">{s.steps.map((step) => step.join(" + ")).join("  →  ")}</td>
                    <td className="num">{fmtNum(s.count)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      ) : null}

      <Section title="Critical operations" hint="Operations marked sensitive or critical by the application or the baseline">
        {!model || (model.sensitiveOperations.length === 0 && !reference) ? <Empty compact title="No sensitive operations identified">Operations become sensitive when events carry a sensitivity of high or critical (via immune.recordBusinessEvent or imported logs).</Empty> : (
          <div className="row tight">
            {model.criticalOperations.map((o) => <Badge key={o} tone="danger" mono>{o} · critical</Badge>)}
            {model.sensitiveOperations.filter((o) => !model.criticalOperations.includes(o)).map((o) => <Badge key={o} tone="warn" mono>{o} · sensitive</Badge>)}
            {model.sensitiveOperations.length === 0 ? <span className="faint">None in the analyzed events.</span> : null}
          </div>
        )}
      </Section>

      <Section title="Role baselines" hint={reference ? `From ${reference.status} baseline rev ${reference.revision}` : undefined}>
        {!baselinesRes.ok ? <Failure failure={baselinesRes.error} what="baselines" /> : !reference ? (
          <Empty title="No baseline exists">A baseline is the statistical profile per role that session risk is scored against. Build a candidate from stored events; it stays inactive until you promote it.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="t">
              <thead>
                <tr>
                  <th>Cohort</th><th className="num">Sessions</th><th className="num">Events</th><th className="num">Known operations</th>
                  <th className="num">Events / session (median · p95)</th><th className="num">Sensitive ops / session (p95)</th><th className="num">Events / min (p99)</th><th className="num">Error rate (median)</th><th>Confidence</th>
                </tr>
              </thead>
              <tbody>
                {cohortRows(reference.profile).map(([name, c]) => (
                  <tr key={name}>
                    <td className="mono">{name}</td>
                    <td className="num">{fmtNum(c.sessions)}</td>
                    <td className="num">{fmtNum(c.events)}</td>
                    <td className="num">{c.knownOperations.length}</td>
                    <td className="num">{fix(c.eventsPerSession.median)} · {fix(c.eventsPerSession.p95)}</td>
                    <td className="num">{fix(c.sensitiveOpsPerSession.p95)}</td>
                    <td className="num">{fix(c.eventsPerMinute.p99)}</td>
                    <td className="num">{fmtPct(c.errorRate.median, 1)}</td>
                    <td>{c.sessions >= reference.profile.minSessionsForConfidence ? <Badge tone="ok">sufficient</Badge> : <Badge tone="warn">low · &lt;{reference.profile.minSessionsForConfidence} sessions</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section title="Baselines" hint="Candidate vs approved">
        {baselines.length === 0 ? null : (
          <div className="stack">
            <div className="table-wrap">
              <table className="t">
                <thead><tr><th>Revision</th><th>Status</th><th className="num">Events</th><th className="num">Sessions</th><th>Window</th><th>Excluded from learning</th><th>Promoted</th><th /></tr></thead>
                <tbody>
                  {baselines.map((b) => (
                    <tr key={b.id}>
                      <td className="mono">rev {b.revision}</td>
                      <td><Badge tone={BASELINE_TONE[b.status]}>{b.status}</Badge></td>
                      <td className="num">{fmtNum(b.eventCount)}</td>
                      <td className="num">{fmtNum(b.sessionCount)}</td>
                      <td className="nowrap"><Time ms={b.windowStart} absolute /> → <Time ms={b.windowEnd} absolute /></td>
                      <td className="small dim">{b.excluded.incidentSessions} incident · {b.excluded.quarantinedSessions} quarantined · {b.excluded.highRiskSessions} high-risk sessions · {b.excluded.blockedEvents} blocked events</td>
                      <td>{b.promotedAt ? <><Time ms={b.promotedAt} /> <span className="faint">by {b.promotedBy}</span></> : <span className="faint">—</span>}</td>
                      <td>
                        <div className="row tight">
                          {b.status === "candidate" ? <ActionButton small variant="primary" label="Promote" path={`/v1/baselines/${b.id}/promote`} confirm="Promote this candidate? Session risk on every agent will be scored against it." /> : null}
                          {b.status === "candidate" || b.status === "approved" ? <ActionButton small label="Propose policies" path={`/v1/baselines/${b.id}/proposals`} doneNote="Drafts created — review them in Policies." /> : null}
                          {b.status === "approved" ? <ActionButton small variant="danger" label="Roll back" path={`/v1/baselines/${b.id}/rollback`} confirm="Roll back to the previously approved baseline?" /> : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {approved && candidate ? (
              <div className="panel">
                <div className="panel-head"><h3>Candidate rev {candidate.revision} compared with approved rev {approved.revision}</h3></div>
                <div className="panel-body stack">
                  <table className="t">
                    <thead><tr><th>Cohort</th><th>Sessions</th><th>Events / session (median)</th><th>Sensitive ops / session (p95)</th><th>New operations</th><th>Operations no longer seen</th></tr></thead>
                    <tbody>
                      {cohortRows(candidate.profile).map(([name, c]) => {
                        const base = name.startsWith("application") ? approved.profile.application : approved.profile.cohorts[name];
                        if (!base) return <tr key={name}><td className="mono">{name}</td><td colSpan={5}><Badge tone="warn">new cohort · not in approved baseline</Badge></td></tr>;
                        const added = c.knownOperations.filter((o) => !base.knownOperations.includes(o));
                        const removed = base.knownOperations.filter((o) => !c.knownOperations.includes(o));
                        return (
                          <tr key={name}>
                            <td className="mono">{name}</td>
                            <td><Delta from={base.sessions} to={c.sessions} /></td>
                            <td><Delta from={base.eventsPerSession.median} to={c.eventsPerSession.median} /></td>
                            <td><Delta from={base.sensitiveOpsPerSession.p95} to={c.sensitiveOpsPerSession.p95} /></td>
                            <td className="mono small">{added.length === 0 ? <span className="faint">none</span> : added.slice(0, 6).join(", ")}</td>
                            <td className="mono small">{removed.length === 0 ? <span className="faint">none</span> : removed.slice(0, 6).join(", ")}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                  {compareRes?.ok ? (
                    <details>
                      <summary className="dim small" style={{ cursor: "pointer" }}>Drift report from the behavioral engine</summary>
                      <div style={{ marginTop: 8 }}><Json value={compareRes.value.report} /></div>
                    </details>
                  ) : compareRes ? <Failure failure={compareRes.error} what="the engine drift report" /> : null}
                </div>
              </div>
            ) : baselines.length > 0 ? (
              <span className="faint small">{candidate ? "No approved baseline to compare the candidate against — this would be the first." : "No candidate baseline. Build one to see how behavior has changed since the approved baseline."}</span>
            ) : null}
          </div>
        )}
      </Section>

      <Section title="Session anomalies" hint="Sessions currently at elevated or high behavioral risk">
        {!anomaliesRes.ok ? <Failure failure={anomaliesRes.error} what="session anomalies" /> : anomaliesRes.value.length === 0 ? (
          <Empty compact title="No anomalous sessions">{approved ? "No session is at elevated or high risk against the approved baseline." : "Sessions are only scored once a baseline is approved and distributed to agents."}</Empty>
        ) : (
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Session</th><th>Role</th><th>Risk</th><th className="num">Score</th><th>Signals</th><th className="num">Events</th><th>Last seen</th></tr></thead>
              <tbody>
                {anomaliesRes.value.map((a) => (
                  <tr key={a.sessionId}>
                    <td><Mono>{a.sessionId.slice(0, 18)}</Mono></td>
                    <td>{a.role ?? <span className="faint">unknown</span>}</td>
                    <td><Badge tone={a.level === "high" ? "danger" : "warn"}>{a.level}</Badge></td>
                    <td className="num">{Math.round(a.score)}</td>
                    <td><div className="row tight">{a.signals.map((s) => <Badge key={s} mono>{s}</Badge>)}</div></td>
                    <td className="num">{a.eventCount}</td>
                    <td><Time ms={a.lastSeenAt} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section title="Pending candidate policies" action={<Link className="btn sm ghost" href="/policies?tab=draft">Review in Policies →</Link>}>
        {candidates.length === 0 ? <Empty compact title="No behavioral policy is waiting for review">Use “Propose policies” on a baseline to have the engine derive rules from it. They arrive as drafts.</Empty> : (
          <div className="table-wrap">
            <table className="t">
              <tbody>
                {candidates.map((p) => (
                  <tr key={p.id}><td><Link className="link primary" href={`/policies/${p.id}`}>{p.title}</Link></td><td><Badge mono>{p.status}</Badge></td><td className="mono dim">{p.action.type}</td><td className="num">{fmtPct(p.confidence)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section title="Training data quality" hint={quality ? `${fmtNum(quality.storedEvents)} stored events` : undefined}>
        <div className="stack">
          {!qualityRes.ok ? <Failure failure={qualityRes.error} what="data quality" /> : !latestImport ? (
            <Empty compact title="No log import yet">{quality && quality.storedEvents > 0 ? `${fmtNum(quality.storedEvents)} events were collected by the runtime agent. A quality report is produced for imported files.` : "No events are stored. Import a log file to get a quality report with the capabilities the data can support."}</Empty>
          ) : (
            <div className="panel">
              <div className="panel-head"><h3>Latest import <Mono dim>{latestImport.importId}</Mono></h3><span className="faint small">{latestImport.format} · <Time ms={latestImport.at} /> · {quality?.imports.length} import(s) total</span></div>
              <div className="panel-body"><QualityView report={latestImport.quality} /></div>
            </div>
          )}
          <LogImport applicationId={appId} />
        </div>
      </Section>
    </>
  );
}
