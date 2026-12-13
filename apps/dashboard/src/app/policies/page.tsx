import type { Policy } from "@immune/policy-schema";
import { AgentDistributionTable, DistributionTrack } from "@/components/distribution";
import { NeedApp } from "@/components/need-app";
import { PolicyCard } from "@/components/policy-card";
import { BatchApprove, ExceptionBox } from "@/components/policy-client";
import { Empty, Failure, PageHeader, Section, TabLinks } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpGet, cpList, items } from "@/lib/cp";
import { isDisruptive } from "@/lib/policy-view";
import type { Approval, BundleDetail, BundleSummary } from "@/lib/types";

export const metadata = { title: "Policies" };

const TABS = ["active", "shadow", "draft", "queue", "retired"] as const;
type Tab = (typeof TABS)[number];
const DRAFT_STATES = new Set<Policy["status"]>(["DRAFT", "VALIDATING", "VALIDATION_FAILED", "VALIDATED", "APPROVED", "REJECTED"]);

const EMPTY: Record<Tab, { title: string; body: string }> = {
  active: { title: "No policy is enforcing", body: "Nothing is being blocked, limited or quarantined by Immune right now. Approved policies appear here once they are moved from shadow to enforce." },
  shadow: { title: "No policy is in shadow mode", body: "Shadow policies evaluate real traffic and record what they would have done, without changing any response. Start an approved policy in shadow to measure its impact." },
  draft: { title: "No drafts", body: "Drafts come from the behavioral engine (Behavior → Propose policies from baseline), from vulnerability exposures (Propose mitigation), or from an exception you describe below." },
  queue: { title: "Nothing is waiting for approval", body: "Validated policies that need a human decision show up here, bound to an exact revision and action hash." },
  retired: { title: "No superseded or revoked policies", body: "" },
};

export default async function PoliciesPage({ searchParams }: { searchParams: Promise<{ tab?: string }> }) {
  const requested = (await searchParams).tab;
  const ctx = await getAppContext();
  if (!ctx.current) return <NeedApp ctx={ctx} />;
  const appId = ctx.current.id;
  const [policiesRes, approvalsRes, bundlesRes] = await Promise.all([
    cpList<Policy>("/v1/policies", { applicationId: appId }),
    cpList<Approval>("/v1/approvals", { applicationId: appId, status: "pending" }),
    cpList<BundleSummary>("/v1/policy-bundles", { applicationId: appId, limit: 10 }),
  ]);
  const policies = items(policiesRes);
  const approvals = items(approvalsRes).filter((a) => a.resourceType === "policy");
  const approvalByPolicy = new Map(approvals.map((a) => [a.resourceId, a]));
  const latest = items(bundlesRes)[0];
  const detailRes = latest ? await cpGet<BundleDetail>(`/v1/policy-bundles/${latest.revision}`, { applicationId: appId }) : null;

  const groups: Record<Tab, Policy[]> = {
    active: policies.filter((p) => p.status === "ENFORCING"),
    shadow: policies.filter((p) => p.status === "SHADOW"),
    draft: policies.filter((p) => DRAFT_STATES.has(p.status)),
    queue: policies.filter((p) => p.status === "PENDING_APPROVAL"),
    retired: policies.filter((p) => p.status === "SUPERSEDED" || p.status === "REVOKED"),
  };
  const tab: Tab = TABS.find((t) => t === requested) ?? (groups.queue.length > 0 ? "queue" : "active");
  const rows = groups[tab];
  const batchable = groups.queue.filter((p) => !isDisruptive(p)).flatMap((p) => {
    const a = approvalByPolicy.get(p.id);
    return a ? [{ id: a.id, actionHash: a.actionHash }] : [];
  });
  const disruptiveQueued = groups.queue.filter(isDisruptive).length;

  return (
    <>
      <PageHeader title="Policies" sub="A policy never goes from proposal to enforcement directly: it is validated, simulated against history, approved by a person, and observed in shadow first." />
      {!policiesRes.ok ? <Failure failure={policiesRes.error} what="policies" /> : null}
      <TabLinks
        base="/policies"
        current={tab}
        tabs={[
          { key: "active", label: "Active", count: groups.active.length },
          { key: "shadow", label: "Shadow", count: groups.shadow.length },
          { key: "draft", label: "Draft", count: groups.draft.length },
          { key: "queue", label: "Approval queue", count: groups.queue.length },
          { key: "retired", label: "Superseded & revoked", count: groups.retired.length },
        ]}
      />

      {tab === "queue" && rows.length > 0 ? (
        <div className="callout" style={{ marginBottom: 14 }}>
          <div className="row between">
            <div>
              <h4>Batch review is limited to observational rules</h4>
              <p>{batchable.length} rule(s) only observe or alert and can be approved together. {disruptiveQueued} disruptive rule(s) can interrupt real users and must be reviewed one by one.</p>
            </div>
            <BatchApprove approvals={batchable} />
          </div>
        </div>
      ) : null}

      {policiesRes.ok && rows.length === 0 ? <Empty title={EMPTY[tab].title}>{EMPTY[tab].body}</Empty> : null}
      <div className="stack">
        {rows.map((p) => (
          <PolicyCard key={p.id} policy={p} approval={approvalByPolicy.get(p.id)} />
        ))}
      </div>

      {tab === "draft" ? (
        <Section title="Natural-language exception">
          <ExceptionBox applicationId={appId} />
        </Section>
      ) : null}

      <Section title="Distribution" hint="Approved is not the same as enforced. These are the states agents have actually reported.">
        {!bundlesRes.ok ? <Failure failure={bundlesRes.error} what="policy bundles" /> : !latest ? (
          <Empty compact title="No policy bundle has been cut">A signed bundle is published the first time a policy enters shadow or enforce, or a baseline is promoted.</Empty>
        ) : (
          <div className="panel">
            <div className="panel-body"><DistributionTrack bundle={latest} /></div>
            <div style={{ borderTop: "1px solid var(--border)" }}>
              {detailRes?.ok ? <AgentDistributionTable bundle={detailRes.value} /> : detailRes ? <div className="panel-body"><Failure failure={detailRes.error} what="per-agent distribution" /></div> : null}
            </div>
          </div>
        )}
      </Section>
    </>
  );
}
