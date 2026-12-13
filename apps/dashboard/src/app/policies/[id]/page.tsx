import type { Policy } from "@immune/policy-schema";
import { notFound } from "next/navigation";
import { AgentDistributionTable, DistributionTrack } from "@/components/distribution";
import { PolicyCard } from "@/components/policy-card";
import { PolicyEditor } from "@/components/policy-client";
import { Badge, Empty, Failure, Json, Mono, PageHeader, Section, Time, policyTone } from "@/components/ui";
import { cpGet, cpList, items } from "@/lib/cp";
import { toProposal } from "@/lib/policy-view";
import type { Approval, BundleDetail, BundleSummary, PolicyVersion } from "@/lib/types";

export const metadata = { title: "Policy" };
const EDITABLE = new Set<Policy["status"]>(["DRAFT", "VALIDATION_FAILED", "REJECTED"]);

export default async function PolicyPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<{ edit?: string }> }) {
  const { id } = await params;
  const editing = (await searchParams).edit === "1";
  const res = await cpGet<Policy>(`/v1/policies/${id}`);
  if (!res.ok) {
    if (res.error.kind === "http" && res.error.status === 404) notFound();
    return <Failure failure={res.error} what="this policy" />;
  }
  const policy = res.value;
  const [versionsRes, approvalsRes, bundlesRes] = await Promise.all([
    cpList<PolicyVersion>(`/v1/policies/${id}/versions`),
    cpList<Approval>("/v1/approvals", { applicationId: policy.applicationId, status: "pending" }),
    cpList<BundleSummary>("/v1/policy-bundles", { applicationId: policy.applicationId, limit: 20 }),
  ]);
  const approval = items(approvalsRes).find((a) => a.resourceType === "policy" && a.resourceId === id);
  const carrying = items(bundlesRes).find((b) => b.policyIds.includes(id));
  const detailRes = carrying ? await cpGet<BundleDetail>(`/v1/policy-bundles/${carrying.revision}`, { applicationId: policy.applicationId }) : null;
  const issues = policy.validation.static?.issues ?? [];

  return (
    <>
      <PageHeader crumbs={[{ href: "/policies", label: "Policies" }]} title={policy.title} sub={<span className="row"><Badge tone={policyTone(policy.status)} mono>{policy.status}</Badge><Mono dim>{policy.id} · rev {policy.revision}</Mono><span className="faint">created <Time ms={policy.createdAt} absolute /></span></span>} />
      <PolicyCard policy={policy} approval={approval} />

      <Section title="Enforcement location and distribution">
        {!carrying ? (
          <Empty compact title="Not in any published bundle">This policy has not been distributed to agents. Only SHADOW and ENFORCING policies ship in signed bundles; evaluation happens in-process in the runtime agent.</Empty>
        ) : (
          <div className="panel">
            <div className="panel-body"><DistributionTrack bundle={carrying} /></div>
            <div style={{ borderTop: "1px solid var(--border)" }}>{detailRes?.ok ? <AgentDistributionTable bundle={detailRes.value} /> : null}</div>
          </div>
        )}
      </Section>

      <Section title="Validation">
        <div className="grid g2">
          <div className="panel pad stack sm">
            <div className="faint small">Static validation</div>
            {!policy.validation.static ? <span className="faint">Not run.</span> : (
              <>
                <span>{policy.validation.static.ok ? "Passed" : "Failed"} · <Time ms={policy.validation.static.at} /></span>
                {issues.map((i) => <div key={`${i.code}${i.path ?? ""}`}><Badge tone={i.severity === "error" ? "danger" : "warn"} mono>{i.code}</Badge> <span className="dim">{i.message}</span></div>)}
              </>
            )}
          </div>
          <div className="panel pad stack sm">
            <div className="faint small">Controlled test (AppClone)</div>
            {policy.validation.controlled ? <span><Badge mono>{policy.validation.controlled.result}</Badge> <span className="faint">job {policy.validation.controlled.verificationJobId}</span></span> : <span className="faint">Not run.</span>}
            <div className="faint small" style={{ marginTop: 8 }}>Rollback strategy</div>
            <Mono>{policy.rollback.strategy}{policy.rollback.previousRevision ? ` → rev ${policy.rollback.previousRevision}` : ""}</Mono>
            <div className="faint small" style={{ marginTop: 8 }}>Expiration</div>
            <span>{policy.expiration}{policy.expiresAt ? <> · <Time ms={policy.expiresAt} absolute /></> : null}</span>
          </div>
        </div>
      </Section>

      <Section title="Definition" hint="Exactly what ships to agents, plus metadata.">
        <Json value={{ scope: policy.scope, conditions: policy.conditions ?? null, onMissingContext: policy.onMissingContext, action: policy.action, mode: policy.mode, priority: policy.priority }} />
      </Section>

      {EDITABLE.has(policy.status) ? (
        <Section title="Edit draft" id="edit">
          {editing ? <PolicyEditor policyId={id} initial={toProposal(policy)} /> : <a className="btn sm" href={`/policies/${id}?edit=1#edit`}>Open editor</a>}
        </Section>
      ) : null}

      <Section title="Versions">
        {!versionsRes.ok ? <Failure failure={versionsRes.error} what="versions" /> : versionsRes.value.length === 0 ? <Empty compact title="No stored versions" /> : (
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Revision</th><th>Status</th><th>Actor</th><th>At</th><th>Response</th></tr></thead>
              <tbody>
                {versionsRes.value.map((v) => (
                  <tr key={`${v.revision}-${v.status}-${v.at}`}>
                    <td><Mono>rev {v.revision}</Mono></td>
                    <td><Badge mono>{v.status}</Badge></td>
                    <td><Mono dim>{v.actor}</Mono></td>
                    <td><Time ms={v.at} absolute /></td>
                    <td><Mono dim>{v.policy?.action?.type ?? "—"} · {v.policy?.mode ?? "—"}</Mono></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </>
  );
}
