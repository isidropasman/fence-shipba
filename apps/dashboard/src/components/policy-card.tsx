import type { Policy } from "@immune/policy-schema";
import Link from "next/link";
import { fmtPct } from "@/lib/format";
import { describeAction, describeCondition, isDisruptive, requiredAuthority } from "@/lib/policy-view";
import type { Approval } from "@/lib/types";
import { ActionButton } from "./action-button";
import { BacktestView } from "./backtest";
import { SimulateButton } from "./policy-client";
import { Badge, Mono, ScopeView, policyTone } from "./ui";

const LEARNED_KINDS = new Set(["historical-data", "runtime", "advisory", "research"]);

function Actions({ policy, approval }: { policy: Policy; approval: Approval | undefined }) {
  const p = `/v1/policies/${policy.id}`;
  const edit = <Link className="btn sm" href={`/policies/${policy.id}?edit=1#edit`}>Edit</Link>;
  const exception = <Link className="btn sm" href="/policies?tab=draft#exception">Add exception</Link>;
  switch (policy.status) {
    case "DRAFT":
    case "VALIDATION_FAILED":
    case "REJECTED":
      return (
        <>
          <SimulateButton policyId={policy.id} primary />
          <ActionButton small label="Validate" path={`${p}/validate`} doneNote="Validation ran — see status." />
          {edit}
          {exception}
          <ActionButton small variant="danger" label="Reject" path={`${p}/revoke`} body={{ reason: "rejected in review" }} confirm="Reject and revoke this draft?" />
        </>
      );
    case "VALIDATED":
      return (
        <>
          <SimulateButton policyId={policy.id} primary />
          <ActionButton small label="Approve · submit for approval" path={`${p}/submit`} doneNote="Submitted." />
          {exception}
          <ActionButton small variant="danger" label="Reject" path={`${p}/revoke`} body={{ reason: "rejected in review" }} confirm="Reject and revoke this policy?" />
        </>
      );
    case "PENDING_APPROVAL":
      return (
        <>
          <SimulateButton policyId={policy.id} primary />
          {approval ? (
            <>
              <ActionButton small label="Approve" path={`/v1/approvals/${approval.id}/approve`} body={{ actionHash: approval.actionHash }} confirm={isDisruptive(policy) ? `Approve "${policy.title}"? Its response is ${policy.action.type}, which can interrupt real users.` : undefined} doneNote="Approved." />
              <ActionButton small variant="danger" label="Reject" path={`/v1/approvals/${approval.id}/reject`} confirm="Reject this approval request?" />
            </>
          ) : (
            <span className="faint small">No pending approval record found for this revision.</span>
          )}
          {exception}
        </>
      );
    case "APPROVED":
      return (
        <>
          <ActionButton small variant="primary" label="Start in shadow" path={`${p}/shadow`} doneNote="Shadow mode — observing only." />
          <ActionButton small label="Enforce" path={`${p}/enforce`} confirm={`Enforce "${policy.title}" now? Shadow mode first is the safer path.`} />
          <ActionButton small variant="danger" label="Revoke" path={`${p}/revoke`} confirm="Revoke this policy?" />
        </>
      );
    case "SHADOW":
      return (
        <>
          <SimulateButton policyId={policy.id} />
          <ActionButton small label="Enforce" path={`${p}/enforce`} confirm={`Enforce "${policy.title}"? It will start changing responses.`} />
          {exception}
          <ActionButton small variant="danger" label="Roll back · revoke" path={`${p}/rollback`} confirm="Roll back this shadow policy? It will be revoked." />
        </>
      );
    case "ENFORCING":
      return (
        <>
          <ActionButton small label="Roll back to shadow" path={`${p}/rollback`} confirm="Stop enforcing and return to shadow mode?" doneNote="Rolled back to shadow." />
          {exception}
          <ActionButton small variant="danger" label="Revoke" path={`${p}/revoke`} confirm="Revoke this enforcing policy? Protection it provides stops with the next bundle." />
        </>
      );
    default:
      return <span className="faint small">No actions in {policy.status}.</span>;
  }
}

export function PolicyCard({ policy, approval }: { policy: Policy; approval?: Approval }) {
  const learned = policy.evidence.filter((e) => LEARNED_KINDS.has(e.kind));
  const authority = requiredAuthority(policy);
  const backtest = policy.validation.backtest;
  const shadow = policy.validation.shadow;
  return (
    <article className="rule">
      <div className="rule-head">
        <div>
          <h3><Link href={`/policies/${policy.id}`}>{policy.title}</Link></h3>
          <div className="row tight" style={{ marginTop: 6 }}>
            <Badge tone={policyTone(policy.status)} mono>{policy.status}</Badge>
            <Badge mono>{policy.category}</Badge>
            <Badge tone={isDisruptive(policy) ? "warn" : "neutral"}>{isDisruptive(policy) ? "disruptive · individual review" : "observational"}</Badge>
            <Mono dim>{policy.id} · rev {policy.revision}</Mono>
          </div>
        </div>
        <div style={{ textAlign: "right" }}>
          <div className="faint small">Confidence</div>
          <div style={{ fontSize: 16, fontWeight: 600 }}>{fmtPct(policy.confidence)}</div>
        </div>
      </div>
      <div className="rule-body">
        <div className="rule-cell">
          <div className="question">What Immune learned</div>
          {learned.length === 0 ? <span className="faint">No learned evidence is attached to this rule.</span> : <div className="stack sm">{learned.slice(0, 3).map((e) => <span key={e.summary}>{e.summary}</span>)}</div>}
        </div>
        <div className="rule-cell">
          <div className="question">Expected behavior</div>
          <span className="dim">Everything inside the scope that does <em>not</em> match:</span>
          <div className="mono" style={{ marginTop: 4, overflowWrap: "anywhere" }}>{describeCondition(policy.conditions)}</div>
          <div className="faint small" style={{ marginTop: 4 }}>Missing context → {policy.onMissingContext}</div>
        </div>
        <div className="rule-cell">
          <div className="question">Why it was proposed</div>
          <span>{policy.explanation || <span className="faint">No explanation provided.</span>}</span>
          <div className="faint small" style={{ marginTop: 4 }}>Source: {policy.source.kind} · {policy.source.generatedBy}{policy.source.ref ? ` · ${policy.source.ref}` : ""}</div>
        </div>
        <div className="rule-cell">
          <div className="question">Evidence</div>
          {policy.evidence.length === 0 ? <span className="faint">None recorded.</span> : (
            <div className="stack sm">
              {policy.evidence.slice(0, 5).map((e) => (
                <div key={`${e.kind}:${e.summary}`}><Badge mono>{e.kind}</Badge> <span className="dim">{e.summary}</span>{e.ref ? <span className="faint mono"> {e.ref}</span> : null}</div>
              ))}
              {policy.evidence.length > 5 ? <span className="faint small">+{policy.evidence.length - 5} more on the policy page</span> : null}
            </div>
          )}
        </div>
        <div className="rule-cell">
          <div className="question">Potential legitimate impact</div>
          {backtest ? <BacktestView report={backtest} /> : <span className="faint">Not simulated yet. Run Simulate to replay this rule against stored history before approving.</span>}
          {shadow ? <div className="faint small" style={{ marginTop: 6 }}>Shadow: {shadow.matches} matches in {shadow.evaluations} evaluations, {shadow.affectedSessions} sessions.</div> : null}
        </div>
        <div className="rule-cell">
          <div className="question">Proposed response</div>
          <div className="mono">{describeAction(policy.action)}</div>
          <div className="faint small" style={{ marginTop: 4 }}>Mode when active: {policy.mode}{policy.action.fallback ? ` · fallback ${policy.action.fallback}` : ""} · priority {policy.priority}</div>
          <div className="question" style={{ marginTop: 12 }}>Required permissions</div>
          {authority ? <Mono>{authority}</Mono> : <span className="dim">none</span>}
          <div className="faint small" style={{ marginTop: 4 }}>{policy.requiresApproval ? "Requires human approval before activation." : "Covered by an automatic authority grant."}</div>
        </div>
        <div className="rule-cell wide">
          <div className="question">Scope</div>
          <ScopeView scope={policy.scope} />
        </div>
      </div>
      <div className="rule-foot">
        <div className="row"><Actions policy={policy} approval={approval} /></div>
      </div>
    </article>
  );
}
