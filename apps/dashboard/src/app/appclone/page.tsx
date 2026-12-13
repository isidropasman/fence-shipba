import type { VerificationJob } from "@immune/shared-types";
import Link from "next/link";
import { ActionButton } from "@/components/action-button";
import { NeedApp } from "@/components/need-app";
import { Badge, Empty, Failure, Mono, PageHeader, Section, Time, type Tone } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpGet, cpList } from "@/lib/cp";
import type { AppStatus } from "@/lib/types";

export const metadata = { title: "AppClone" };

const RESULT_MEANING: Record<NonNullable<VerificationJob["result"]>, { tone: Tone; meaning: string }> = {
  "vulnerability-reproduced": { tone: "danger", meaning: "The controlled test triggered the weakness in the clone." },
  "not-reproduced-under-tested-conditions": { tone: "neutral", meaning: "The test did not trigger it. This does not prove the weakness is absent." },
  "mitigation-verified-under-tested-conditions": { tone: "ok", meaning: "With the mitigation, the test was stopped and regressions passed — for the conditions tested." },
  "regression-detected": { tone: "danger", meaning: "The mitigation or fix broke a legitimate workflow." },
  "insufficient-fidelity": { tone: "warn", meaning: "The clone differs too much from production to draw a conclusion." },
  inconclusive: { tone: "warn", meaning: "The run finished without a usable signal." },
};

export default async function AppClonePage() {
  const ctx = await getAppContext();
  if (!ctx.current) return <NeedApp ctx={ctx} />;
  const appId = ctx.current.id;
  const [jobsRes, statusRes] = await Promise.all([cpList<VerificationJob>("/v1/verifications", { applicationId: appId }), cpGet<AppStatus>(`/v1/applications/${appId}/status`)]);
  const available = statusRes.ok ? statusRes.value.appCloneAvailable : null;

  return (
    <>
      <PageHeader
        title="AppClone"
        sub="Isolated copies of the application where security tests and regression suites run before a policy is trusted or an endpoint is restored. Results are classified exactly; “verified” always means under the tested conditions."
        actions={<ActionButton label="Request policy validation run" path="/v1/verifications" body={{ applicationId: appId, kind: "policy-validation", target: {} }} doneNote="Verification job queued." />}
      />
      {available === false ? (
        <div className="callout warn" style={{ marginBottom: 18 }}>
          <h4>AppClone is not available for this application</h4>
          <p>No sandbox runner is configured, so queued jobs will not be picked up. See infrastructure/sandbox/README.md to enable the local container runner.</p>
        </div>
      ) : null}
      <Section title="Verification jobs">
        {!jobsRes.ok ? <Failure failure={jobsRes.error} what="verification jobs" /> : jobsRes.value.length === 0 ? (
          <Empty title="No verification has been requested">Jobs are created from an incident (remediation or restoration verification) or here (policy validation). Each one records its evidence step by step and its limitations.</Empty>
        ) : (
          <div className="stack">
            {jobsRes.value.map((j) => (
              <div key={j.id} className="panel">
                <div className="panel-head">
                  <div className="row">
                    <Mono>{j.id}</Mono><Badge>{j.kind}</Badge>
                    <Badge tone={j.status === "completed" ? "neutral" : j.status === "failed" || j.status === "timed-out" ? "danger" : "warn"}>{j.status}</Badge>
                    {j.incidentId ? <Link className="link small dim" href={`/incidents/${j.incidentId}`}>incident {j.incidentId.slice(0, 10)} →</Link> : null}
                  </div>
                  <span className="faint small">created <Time ms={j.createdAt} /> · finished <Time ms={j.finishedAt} /></span>
                </div>
                <div className="panel-body stack">
                  <div className="row">
                    <span className="faint small">Result</span>
                    {j.result ? <><Badge mono tone={RESULT_MEANING[j.result].tone}>{j.result}</Badge><span className="dim">{RESULT_MEANING[j.result].meaning}</span></> : <span className="faint">no result yet</span>}
                  </div>
                  <div className="row" style={{ gap: 20 }}>
                    <span className="small"><span className="faint">Security tests</span> {j.securityTestsPass === null ? "not run" : j.securityTestsPass ? "pass" : "fail"}</span>
                    <span className="small"><span className="faint">Regression tests</span> {j.regressionTestsPass === null ? "not run" : j.regressionTestsPass ? "pass" : "fail"}</span>
                    <span className="small"><span className="faint">Target</span> <Mono dim>{Object.entries(j.target).filter(([, v]) => v).map(([k, v]) => `${k}=${v}`).join(" ") || "current deployment"}</Mono></span>
                  </div>
                  {j.evidence.length > 0 ? (
                    <table className="t">
                      <thead><tr><th>Step</th><th>Outcome</th><th>Detail</th></tr></thead>
                      <tbody>{j.evidence.map((e, i) => <tr key={`${i}${e.step}`}><td>{e.step}</td><td><Mono>{e.outcome}</Mono></td><td className="dim">{e.detail ?? "—"}</td></tr>)}</tbody>
                    </table>
                  ) : null}
                  {j.limitations.map((l) => <span key={l} className="faint small">Limitation: {l}</span>)}
                </div>
              </div>
            ))}
          </div>
        )}
      </Section>
    </>
  );
}
