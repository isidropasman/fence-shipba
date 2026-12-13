import { INCIDENT_TRANSITIONS, type Incident, type IncidentTimelineEntry, type VerificationJob } from "@immune/shared-types";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ActionButton } from "@/components/action-button";
import { Checklist } from "@/components/checklist";
import { Badge, Dot, Empty, Failure, List, Mono, PageHeader, ScopeView, Time, type Tone, containmentTone, distributionTone, incidentTone, policyTone, quarantineTone, severityTone } from "@/components/ui";
import { cpGet, cpList, items } from "@/lib/cp";
import { fmtPct, fmtTime } from "@/lib/format";
import type { Approval, QuarantineView, RemediationContext } from "@/lib/types";

export const metadata = { title: "Incident" };

const CONTAINED_ANSWER: Record<Incident["containmentStatus"], { text: string; tone: Tone }> = {
  none: { text: "No. Nothing has been contained.", tone: "danger" },
  requested: { text: "Not yet. Containment was requested and is waiting for approval or agent confirmation.", tone: "warn" },
  partial: { text: "Partially. Some live agents have not confirmed the quarantine.", tone: "warn" },
  contained: { text: "Yes. Every live agent confirmed the quarantine is active.", tone: "ok" },
  failed: { text: "No. Containment failed — agents rejected the bundle.", tone: "danger" },
  restored: { text: "Containment was lifted; the endpoint is serving traffic again.", tone: "neutral" },
};

function verifiedAnswer(jobs: VerificationJob[]): { text: string; tone: Tone } {
  const done = jobs.filter((j) => j.status === "completed" && j.result !== null).sort((a, b) => (b.finishedAt ?? 0) - (a.finishedAt ?? 0))[0];
  if (!done) {
    const running = jobs.some((j) => j.status === "queued" || j.status === "running");
    return running ? { text: "Not yet. A verification job is in progress.", tone: "warn" } : { text: "No. No verification has been run for this incident.", tone: "neutral" };
  }
  if (done.result === "mitigation-verified-under-tested-conditions") return { text: "Verified under the tested conditions only — see limitations below.", tone: "ok" };
  return { text: `No. Latest verification result: ${done.result}.`, tone: done.result === "regression-detected" || done.result === "vulnerability-reproduced" ? "danger" : "warn" };
}

export default async function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const incidentRes = await cpGet<Incident>(`/v1/incidents/${id}`);
  if (!incidentRes.ok) {
    if (incidentRes.error.kind === "http" && incidentRes.error.status === 404) notFound();
    return <Failure failure={incidentRes.error} what="this incident" />;
  }
  const incident = incidentRes.value;
  const [timelineRes, remediationRes, quarantinesRes, verificationsRes, approvalsRes] = await Promise.all([
    cpList<IncidentTimelineEntry>(`/v1/incidents/${id}/timeline`),
    cpGet<RemediationContext>(`/v1/incidents/${id}/remediation`),
    cpList<QuarantineView>("/v1/quarantines", { applicationId: incident.applicationId, incidentId: id }),
    cpList<VerificationJob>("/v1/verifications", { applicationId: incident.applicationId, incidentId: id }),
    cpList<Approval>("/v1/approvals", { applicationId: incident.applicationId, status: "pending" }),
  ]);
  const timeline = [...items(timelineRes)].sort((a, b) => a.at - b.at);
  const remediation = remediationRes.ok ? remediationRes.value : null;
  const quarantines = items(quarantinesRes);
  const verifications = items(verificationsRes);
  const quarantineIds = new Set(quarantines.map((q) => q.id));
  const approvals = items(approvalsRes).filter((a) => a.resourceType === "quarantine" && quarantineIds.has(a.resourceId));
  const actions = timeline.filter((t) => t.kind === "action" || t.kind === "approval" || t.kind === "notification");
  const evidence = timeline.filter((t) => t.kind === "evidence" || t.kind === "signal");
  const contained = CONTAINED_ANSWER[incident.containmentStatus];
  const verified = verifiedAnswer(verifications);
  const canContain = INCIDENT_TRANSITIONS[incident.state].includes("CONTAINING") && quarantines.every((q) => q.state === "RESTORED");
  const nextStates = INCIDENT_TRANSITIONS[incident.state].filter((s) => s !== "CONTAINING" && s !== "CONTAINED" && s !== "PARTIALLY_CONTAINED" && s !== "CONTAINMENT_FAILED");

  return (
    <>
      <PageHeader
        crumbs={[{ href: "/incidents", label: "Incidents" }]}
        title={incident.title}
        sub={
          <span className="row">
            <Badge tone={severityTone(incident.severity)}>{incident.severity}</Badge>
            <Badge tone={incidentTone(incident.state)} mono>{incident.state}</Badge>
            <Mono dim>{incident.id}</Mono>
            <span className="faint">opened {fmtTime(incident.createdAt)}</span>
          </span>
        }
      />

      <div className="grid g2" style={{ marginBottom: 28 }}>
        <div className={`callout ${contained.tone === "neutral" ? "" : contained.tone}`}>
          <div className="question">Is it contained?</div>
          <p className="verdict" style={{ color: "var(--text)" }}>{contained.text}</p>
        </div>
        <div className={`callout ${verified.tone === "neutral" ? "" : verified.tone}`}>
          <div className="question">Is the fix verified?</div>
          <p className="verdict" style={{ color: "var(--text)" }}>{verified.text}</p>
        </div>
      </div>

      <div className="grid g-main">
        <div className="stack lg">
          <section>
            <div className="question">1 · What happened</div>
            <div className="panel pad stack sm">
              <p>
                <strong>{incident.title}</strong> — detected by <Mono>{incident.detectionSource}</Mono> on <Time ms={incident.createdAt} absolute />, built from{" "}
                {incident.signalCount} signal{incident.signalCount === 1 ? "" : "s"} folded into this incident.
              </p>
              {incident.behavioralDeviations.length > 0 ? <List items={incident.behavioralDeviations} empty="" /> : null}
            </div>
          </section>

          <section>
            <div className="question">2 · Why Immune believes it</div>
            <div className="panel pad stack">
              <div className="row">
                <span className="dim">Confidence</span>
                <strong>{fmtPct(incident.confidence)}</strong>
                <span className="bar accent" style={{ width: 120 }}><i style={{ width: fmtPct(incident.confidence) }} /></span>
                {incident.vulnerabilityId ? (
                  <span className="row tight">
                    <span className="dim">linked advisory</span>
                    <Link href={`/vulnerabilities?q=${encodeURIComponent(incident.vulnerabilityId)}`}><Badge mono>{incident.vulnerabilityId}</Badge></Link>
                    {remediation?.vulnerability?.replayed ? <Badge tone="warn">replayed advisory</Badge> : null}
                  </span>
                ) : null}
              </div>
              {evidence.length > 0 ? (
                <ul className="plain">
                  {evidence.slice(-8).map((e) => (
                    <li key={e.id}><span><Mono dim>{fmtTime(e.at).slice(11)}</Mono> {e.summary}</span></li>
                  ))}
                </ul>
              ) : (
                <p className="faint">No evidence entries have been recorded on the timeline beyond the detection itself.</p>
              )}
            </div>
          </section>

          <section>
            <div className="question">3 · What was affected</div>
            <div className="impact">
              <div className="potential">
                <div className="tag">Potential impact · what could happen</div>
                <p>{incident.potentialImpact || <span className="faint">Not assessed.</span>}</p>
              </div>
              <div className={incident.observedImpact ? "observed" : "observed none"}>
                <div className="tag">Observed impact · what evidence shows happened</div>
                <p>{incident.observedImpact ?? <span className="faint">Not established. No evidence of actual impact has been recorded — this is not the same as “no impact”.</span>}</p>
              </div>
            </div>
            <div className="grid g2" style={{ marginTop: 12 }}>
              <div className="panel pad">
                <div className="faint small" style={{ marginBottom: 6 }}>Endpoints ({incident.affectedEndpoints.length})</div>
                {incident.affectedEndpoints.length === 0 ? <span className="faint">None attributed.</span> : (
                  <div className="stack sm">{incident.affectedEndpoints.map((e) => <Mono key={`${e.method} ${e.route}`}>{e.method} {e.route}</Mono>)}</div>
                )}
              </div>
              <div className="panel pad">
                <div className="faint small" style={{ marginBottom: 6 }}>Sessions ({incident.affectedSessions.length}) · pseudonymized</div>
                {incident.affectedSessions.length === 0 ? <span className="faint">None attributed.</span> : (
                  <div className="row tight">{incident.affectedSessions.slice(0, 12).map((s) => <Badge key={s} mono>{s.slice(0, 14)}</Badge>)}{incident.affectedSessions.length > 12 ? <span className="faint small">+{incident.affectedSessions.length - 12} more</span> : null}</div>
                )}
              </div>
            </div>
          </section>

          <section>
            <div className="question">4 · What Immune did</div>
            <div className="panel pad stack">
              {actions.length === 0 && quarantines.length === 0 ? (
                <p className="faint">Nothing yet. Immune recorded the incident and took no enforcement action.</p>
              ) : (
                <ul className="plain">
                  {actions.map((a) => (
                    <li key={a.id}><span><Mono dim>{fmtTime(a.at).slice(11)}</Mono> <span className="faint">{a.kind}</span> {a.summary} <span className="faint">· {a.actor}</span></span></li>
                  ))}
                </ul>
              )}
              {remediation && remediation.activePolicies.length > 0 ? (
                <div>
                  <div className="faint small" style={{ marginBottom: 6 }}>Policies active for this incident</div>
                  <div className="stack sm">
                    {remediation.activePolicies.map((p) => (
                      <div key={p.id} className="row">
                        <Badge tone={policyTone(p.status)} mono>{p.status}</Badge>
                        <Link className="link" href={`/policies/${p.id}`}>{p.title}</Link>
                        <Mono dim>{p.action.type}</Mono>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>
          </section>

          <section>
            <div className="question">5 · What remains uncertain</div>
            <div className="panel pad">
              <List items={[...new Set([...incident.uncertainties, ...(remediation?.uncertainties ?? [])])]} empty="No uncertainties were recorded. That means none were written down, not that none exist." />
            </div>
          </section>

          <section>
            <div className="question">6 · What the developer should do</div>
            <div className="panel pad stack">
              <List items={[...new Set([...incident.remediationRecommendations, ...(remediation?.recommendations ?? [])])]} empty="No remediation recommendation has been generated for this incident." />
              {remediation && remediation.dependencyUpgrades.length > 0 ? (
                <table className="t">
                  <thead><tr><th>Package</th><th>Installed</th><th>Fixed in</th></tr></thead>
                  <tbody>
                    {remediation.dependencyUpgrades.map((d) => (
                      <tr key={d.package}><td><Mono>{d.package}</Mono></td><td><Mono>{d.installedVersion}</Mono></td><td>{d.fixedVersion ? <Mono>{d.fixedVersion}</Mono> : <span className="faint">no fixed version known</span>}</td></tr>
                    ))}
                  </tbody>
                </table>
              ) : null}
              <p className="faint small">The same remediation context is available to coding agents through the MCP tool <Mono>get_remediation_context</Mono> with incident id <Mono>{incident.id}</Mono>.</p>
              {!remediationRes.ok ? <Failure failure={remediationRes.error} what="remediation context" /> : null}
            </div>
          </section>

          <section>
            <div className="question">7 · Containment and quarantine</div>
            <div className="stack">
              {approvals.map((a) => (
                <div key={a.id} className="callout warn">
                  <h4>{a.kind === "restoration" ? "Restoration" : "Containment"} is waiting for your approval</h4>
                  <p>{a.summary}</p>
                  <p className="faint small">Requested by {a.requestedBy} · expires <Time ms={a.expiresAt} /> · bound to action hash <Mono>{a.actionHash.slice(0, 16)}…</Mono></p>
                  <div className="row">
                    <ActionButton label={a.kind === "restoration" ? "Authorize restoration" : "Approve containment"} variant="primary" small path={`/v1/approvals/${a.id}/approve`} body={{ actionHash: a.actionHash }} doneNote="Approved." />
                    <ActionButton label="Reject" small path={`/v1/approvals/${a.id}/reject`} confirm="Reject this request?" />
                  </div>
                </div>
              ))}
              {quarantines.length === 0 ? (
                <Empty compact title="No endpoint is quarantined for this incident" action={canContain ? (
                  <ActionButton label="Quarantine affected endpoints" variant="danger" small path={`/v1/incidents/${id}/contain`} confirm="Request quarantine of this incident's affected endpoints? Requests to them will receive 503 until restored." disabledReason={incident.affectedEndpoints.length === 0 ? "No affected endpoints to scope a quarantine to" : undefined} />
                ) : undefined}>
                  Quarantine makes the affected endpoints answer 503 on every live agent while the rest of the application keeps working. Depending on the authority matrix this either runs immediately or asks for approval first.
                </Empty>
              ) : null}
              {quarantines.map((q) => (
                <div key={q.id} className="panel">
                  <div className="panel-head">
                    <div className="row">
                      <Badge tone={quarantineTone(q.state)} mono>{q.state}</Badge>
                      <Mono dim>{q.id}</Mono>
                      {q.reviewOverdue ? <Badge tone="warn">review overdue — still quarantined</Badge> : null}
                    </div>
                    {q.distribution ? <Badge tone={distributionTone(q.distribution.state)}>{q.distribution.state} · {q.distribution.active}/{q.distribution.liveAgents} agents active</Badge> : <span className="faint small">not distributed yet</span>}
                  </div>
                  <div className="panel-body stack">
                    <dl className="kv">
                      <dt>Scope</dt><dd><ScopeView scope={q.scope} /></dd>
                      <dt>Reason</dt><dd>{q.reason}</dd>
                      <dt>Operational impact</dt><dd>{q.operationalImpact || <span className="faint">not stated</span>}</dd>
                      <dt>Authorized by</dt><dd><Mono>{q.authorizedBy}</Mono></dd>
                      <dt>Review at</dt><dd><Time ms={q.reviewAt} absolute /> <span className="faint">(a passed review date never restores automatically)</span></dd>
                      <dt>Policy</dt><dd><Link className="link mono" href={`/policies/${q.policyId}`}>{q.policyId}</Link></dd>
                    </dl>
                    {q.state !== "RESTORED" ? (
                      <>
                        <div className="faint small">Restoration checklist</div>
                        <Checklist checklist={q.checklist} />
                        <div className="row">
                          <ActionButton label="Request restoration" small path={`/v1/quarantines/${q.id}/request-restoration`} doneNote="Restoration approval requested." />
                          <ActionButton label="Restore endpoint" small variant="primary" path={`/v1/quarantines/${q.id}/restore`} confirm="Lift the quarantine and serve traffic on this endpoint again?" disabledReason={Object.values(q.checklist).every(Boolean) ? undefined : "All six checklist conditions must be met first"} doneNote="Restored." />
                        </div>
                      </>
                    ) : (
                      <p className="dim">Restored <Time ms={q.restoredAt} absolute />.</p>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section>
            <div className="question">8 · Verification</div>
            <div className="stack">
              <div className="panel pad">
                <div className="faint small" style={{ marginBottom: 6 }}>Required before this incident can be considered fixed</div>
                <List items={[...new Set([...incident.verificationRequirements, ...(remediation?.verificationRequirements ?? [])])]} empty="No verification requirements have been defined." />
              </div>
              {verifications.length === 0 ? (
                <Empty compact title="No verification job has run" action={<ActionButton label="Request remediation verification" small path="/v1/verifications" body={{ applicationId: incident.applicationId, kind: "remediation-verification", incidentId: id, target: {} }} doneNote="Verification job queued." />}>
                  A verification job replays the security test and the regression suite against an AppClone environment. Until one completes, the fix is unverified.
                </Empty>
              ) : (
                <div className="table-wrap">
                  <table className="t">
                    <thead><tr><th>Job</th><th>Kind</th><th>Status</th><th>Result</th><th>Security tests</th><th>Regression tests</th><th>Finished</th></tr></thead>
                    <tbody>
                      {verifications.map((v) => (
                        <tr key={v.id}>
                          <td><Link className="link mono" href="/appclone">{v.id.slice(0, 10)}</Link></td>
                          <td>{v.kind}</td>
                          <td><Badge tone={v.status === "completed" ? "neutral" : v.status === "failed" || v.status === "timed-out" ? "danger" : "warn"}>{v.status}</Badge></td>
                          <td>{v.result ? <Badge mono tone={v.result === "mitigation-verified-under-tested-conditions" ? "ok" : v.result === "regression-detected" || v.result === "vulnerability-reproduced" ? "danger" : "warn"}>{v.result}</Badge> : <span className="faint">—</span>}</td>
                          <td>{v.securityTestsPass === null ? <span className="faint">not run</span> : v.securityTestsPass ? "pass" : "fail"}</td>
                          <td>{v.regressionTestsPass === null ? <span className="faint">not run</span> : v.regressionTestsPass ? "pass" : "fail"}</td>
                          <td><Time ms={v.finishedAt} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>

          <section>
            <div className="question">Timeline · oldest first</div>
            {!timelineRes.ok ? <Failure failure={timelineRes.error} what="the timeline" /> : timeline.length === 0 ? <Empty compact title="No timeline entries" /> : (
              <div className="timeline">
                {timeline.map((t) => (
                  <div key={t.id} className="tl">
                    <span className="at">{fmtTime(t.at).slice(5)}</span>
                    <span className="rail"><Dot tone={t.kind === "action" || t.kind === "approval" ? "accent" : t.kind === "signal" ? "danger" : t.kind === "verification" ? "ok" : "neutral"} /></span>
                    <div className="body">
                      <div className="kind">{t.kind} · {t.actor}</div>
                      <div>{t.summary}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>

        <aside className="stack" style={{ position: "sticky", top: 20 }}>
          <div className="panel pad">
            <dl className="kv" style={{ gridTemplateColumns: "110px minmax(0,1fr)" }}>
              <dt>State</dt><dd><Badge tone={incidentTone(incident.state)} mono>{incident.state}</Badge></dd>
              <dt>Containment</dt><dd><Badge tone={containmentTone(incident.containmentStatus)}>{incident.containmentStatus}</Badge></dd>
              <dt>Severity</dt><dd>{incident.severity}</dd>
              <dt>Confidence</dt><dd>{fmtPct(incident.confidence)}</dd>
              <dt>Source</dt><dd><Mono>{incident.detectionSource}</Mono></dd>
              <dt>Owner</dt><dd>{incident.assignedOwner ?? <span className="faint">unassigned</span>}</dd>
              <dt>Signals</dt><dd>{incident.signalCount}</dd>
              <dt>Updated</dt><dd><Time ms={incident.updatedAt} /></dd>
              <dt>Resolved</dt><dd><Time ms={incident.resolvedAt} /></dd>
            </dl>
          </div>
          <div className="panel pad stack sm">
            <div className="faint small">Move incident to</div>
            {nextStates.length === 0 ? <span className="faint">No manual transition is available from {incident.state}.</span> : (
              <div className="row tight">
                {nextStates.map((s) => (
                  <ActionButton key={s} label={s} small path={`/v1/incidents/${id}/transition`} body={{ to: s }} confirm={s === "DISMISSED" || s === "RESOLVED" ? `Mark this incident ${s}?` : undefined} />
                ))}
              </div>
            )}
            <span className="faint small">Containment states change only through quarantine actions and agent acknowledgements.</span>
          </div>
        </aside>
      </div>
    </>
  );
}
