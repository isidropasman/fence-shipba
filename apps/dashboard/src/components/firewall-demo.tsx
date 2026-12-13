"use client";

import type { Policy } from "@immune/policy-schema";
import { type Result, err, ok } from "@immune/shared-types";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { callControlPlane } from "@/lib/browser-api";
import { fmtAgo, fmtClock, fmtNum, fmtPct } from "@/lib/format";
import { CodeInventorySection, FunnelSection, LogSourcesSection } from "@/components/firewall-demo-panels";
import { type Approval, type CodeInventoryView, type CodeProposal, type DatadogSourceView, type ExternalIntegration, type ExternalState, type FunnelView, type LogDrainProposal, type LogDrainView, SECURITY_EVENT_TYPES, type ValidateResponse } from "@/lib/types";

type Rec = Record<string, unknown>;
type Tone = "ok" | "danger" | "warn" | "neutral";
type PolicyWithExternal = Policy & { external: ExternalState[] };

const isRec = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);
const rec = (v: unknown): Rec => (isRec(v) ? v : {});
const num = (r: Rec, k: string): number | null => (typeof r[k] === "number" ? r[k] : null);
const str = (r: Rec, k: string): string | null => (typeof r[k] === "string" ? r[k] : null);

interface FeedRow {
  id: string;
  at: number;
  tone: Tone;
  label: string;
  text: string;
}

const MAX_FEED_ROWS = 300;

function rowsOf(type: string, id: string, at: number, d: Rec): FeedRow[] {
  switch (type) {
    case "log-drain.batch": {
      const lines = Array.isArray(d.sample) ? d.sample.map(rec) : [];
      const omitted = num(d, "sampleOmitted") ?? 0;
      const summary: FeedRow = { id, at, tone: "neutral", label: "BATCH", text: `${num(d, "accepted") ?? 0} accepted · ${num(d, "skipped") ?? 0} skipped · ${num(d, "findings") ?? 0} findings${omitted > 0 ? ` · showing last ${lines.length} of ${lines.length + omitted} lines` : ""}` };
      // Newest first, like the rest of the feed.
      const sample = lines.map((line, i): FeedRow => {
        const status = num(line, "status") ?? 0;
        return { id: `${id}:${i}`, at: num(line, "at") ?? at, tone: status >= 400 ? "warn" : "neutral", label: String(status), text: `${str(line, "method") ?? ""} ${str(line, "path") ?? ""} · ${str(line, "network") ?? "?"}${str(line, "country") ? ` ${str(line, "country")}` : ""} · ${str(line, "userAgent") || "no user agent"}` };
      });
      return [summary, ...sample.reverse()];
    }
    case "log-drain.finding":
      return [{ id, at, tone: "danger", label: "FINDING", text: `${str(d, "kind") ?? ""} ${str(d, "value") ?? ""} · ${Array.isArray(d.rules) ? d.rules.join(", ") : ""} · suggested ${str(d, "suggestedAction") ?? "?"} · ${d.deduplicated === true ? `seen in ${num(d, "occurrences") ?? "?"} windows` : "new proposal"}` }];
    case "code-inventory.received": {
      const diff = rec(rec(d.diff).counts);
      const proposals = rec(d.proposals);
      return [{ id, at, tone: d.applied === false ? "warn" : "ok", label: "CODE", text: `${(str(d, "commit") ?? "").slice(0, 10)} · ${num(d, "endpoints") ?? 0} endpoints · +${num(diff, "added") ?? 0} −${num(diff, "removed") ?? 0} ~${num(diff, "changed") ?? 0} · ${num(proposals, "drafted") ?? 0} new rule drafts · ${num(proposals, "stale") ?? 0} out of date${d.applied === false ? " · older than the manifest in force, not applied" : ""}` }];
    }
    case "policy.updated":
      return [{ id, at, tone: str(d, "status") === "ENFORCING" ? "ok" : "neutral", label: "POLICY", text: `${str(d, "status") ?? ""} · ${str(d, "title") ?? ""}` }];
    case "policy.external":
      return [{ id, at, tone: str(d, "status") === "active" ? "ok" : "warn", label: "FIREWALL", text: `${str(d, "provider") ?? ""} ${str(d, "status") ?? ""}${str(d, "resourceId") ? ` · rule ${str(d, "resourceId")}` : ""}${Array.isArray(d.reasons) && d.reasons.length ? ` · ${d.reasons.join("; ")}` : ""}` }];
    case "approval.created":
    case "approval.decided": {
      const a = rec(d.approval);
      return [{ id, at, tone: "warn", label: "APPROVAL", text: `${str(a, "status") ?? ""} · ${str(a, "summary") ?? ""}` }];
    }
    default:
      return [];
  }
}

const ORIGIN_LABEL: Record<LogDrainProposal["kind"], string> = { country: "Country", cidr: "Network", "user-agent": "User agent" };
const CAN_ACTIVATE = new Set<Policy["status"]>(["DRAFT", "VALIDATION_FAILED", "VALIDATED", "PENDING_APPROVAL", "APPROVED", "SHADOW"]);

function externalTone(status: string): Tone {
  if (status === "active") return "ok";
  if (status === "failed" || status === "rollback-failed" || status === "forbidden" || status === "rejected" || status === "drifted") return "danger";
  return "warn";
}

/** Walks one proposal through the ordinary lifecycle; every step is the same API call a reviewer would make by hand. */
async function approveAndEnforce(policyId: string, applicationId: string): Promise<Result<true, string>> {
  const loaded = await callControlPlane<PolicyWithExternal>(`/v1/policies/${policyId}`);
  if (!loaded.ok) return loaded;
  let status = loaded.value.status;
  if (status === "DRAFT" || status === "VALIDATION_FAILED") {
    const validated = await callControlPlane<ValidateResponse>(`/v1/policies/${policyId}/validate`, { method: "POST", body: {} });
    if (!validated.ok) return validated;
    status = validated.value.policy.status;
    if (status !== "VALIDATED") return err(`Validation failed: ${[...validated.value.static.issues, ...validated.value.conflicts].map((i) => i.message).join("; ") || "no detail"}`);
  }
  if (status === "VALIDATED") {
    const submitted = await callControlPlane<{ policy: Policy }>(`/v1/policies/${policyId}/submit`, { method: "POST", body: {} });
    if (!submitted.ok) return submitted;
    status = submitted.value.policy.status;
  }
  if (status === "PENDING_APPROVAL") {
    const pending = await callControlPlane<{ items: Approval[] }>(`/v1/approvals?applicationId=${encodeURIComponent(applicationId)}&status=pending&limit=200`);
    if (!pending.ok) return pending;
    const approval = pending.value.items.find((a) => a.policyId === policyId && a.kind === "policy-activation");
    if (!approval) return err("The policy is pending approval but its approval was not found.");
    const approved = await callControlPlane<unknown>(`/v1/approvals/${approval.id}/approve`, { method: "POST", body: { actionHash: approval.actionHash, comment: "approved from the firewall demo" } });
    if (!approved.ok) return approved;
    status = "APPROVED";
  }
  if (status === "APPROVED" || status === "SHADOW") {
    const enforced = await callControlPlane<unknown>(`/v1/policies/${policyId}/enforce`, { method: "POST", body: {} });
    if (!enforced.ok) return enforced;
    return ok(true);
  }
  return err(`The policy is ${status}; it cannot be enforced from here.`);
}

async function approveDeployment(approvalId: string): Promise<Result<true, string>> {
  const approval = await callControlPlane<Approval>(`/v1/approvals/${approvalId}`);
  if (!approval.ok) return approval;
  const approved = await callControlPlane<unknown>(`/v1/approvals/${approvalId}/approve`, { method: "POST", body: { actionHash: approval.value.actionHash, comment: "approved from the firewall demo" } });
  return approved.ok ? ok(true) : approved;
}

/** What the dashboard server saw when it requested the configured target once, while rendering the page. */
export interface TargetPreview {
  url: string;
  status: number | null;
  checkedAt: number;
  /** The response header that forbids showing the target in a frame, when there is one. */
  blockedBy: string | null;
  unreachable: string | null;
}

interface Props {
  applicationId: string | null;
  controlPlaneError: string | null;
  target: TargetPreview | null;
}

interface LoggedStatus {
  at: number;
  status: number;
  method: string;
  path: string;
}

function lastLoggedStatus(d: Rec): LoggedStatus | null {
  const lines = Array.isArray(d.sample) ? d.sample.map(rec) : [];
  const line = lines[lines.length - 1];
  if (!line) return null;
  const status = num(line, "status");
  const at = num(line, "at");
  return status === null || at === null ? null : { at, status, method: str(line, "method") ?? "", path: str(line, "path") ?? "" };
}

interface Snapshot {
  drains: LogDrainView[];
  proposals: LogDrainProposal[];
  enforcing: PolicyWithExternal[];
  vercel: ExternalIntegration | null;
  sources: DatadogSourceView[];
  funnel: FunnelView | null;
  funnelSource: string | null;
  inventory: CodeInventoryView | null;
  codeProposals: CodeProposal[];
  error: string | null;
}

const EMPTY: Omit<Snapshot, "error"> = { drains: [], proposals: [], enforcing: [], vercel: null, sources: [], funnel: null, funnelSource: null, inventory: null, codeProposals: [] };

export function FirewallDemo({ applicationId, controlPlaneError, target }: Props) {
  const [logged, setLogged] = useState<LoggedStatus | null>(null);
  const [data, setData] = useState<Snapshot>({ ...EMPTY, error: controlPlaneError });
  const [feed, setFeed] = useState<FeedRow[]>([]);
  const [stream, setStream] = useState<"connecting" | "open" | "closed">("connecting");
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<{ id: string; text: string } | null>(null);
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const refresh = useCallback(async () => {
    if (!applicationId) return;
    const q = `applicationId=${encodeURIComponent(applicationId)}`;
    const app = encodeURIComponent(applicationId);
    const [drains, proposals, enforcing, integrations, sources, inventory, codeProposals] = await Promise.all([
      callControlPlane<{ items: LogDrainView[] }>(`/v1/integrations/vercel/log-drains?${q}`),
      callControlPlane<{ items: LogDrainProposal[] }>(`/v1/integrations/vercel/log-drains/proposals?${q}&limit=50`),
      callControlPlane<{ items: PolicyWithExternal[] }>(`/v1/policies?${q}&status=ENFORCING&limit=100`),
      callControlPlane<{ vercel: ExternalIntegration }>("/v1/integrations"),
      callControlPlane<{ items: DatadogSourceView[] }>(`/v1/integrations/datadog/log-sources?${q}`),
      callControlPlane<CodeInventoryView>(`/v1/applications/${app}/code-inventory`),
      callControlPlane<{ items: CodeProposal[] }>(`/v1/applications/${app}/code-inventory/proposals`),
    ]);
    const drain = drains.ok ? drains.value.items[0] : undefined;
    const source = sources.ok ? sources.value.items[0] : undefined;
    const funnelPath = drain ? `/v1/integrations/vercel/log-drains/${drain.id}/funnel` : source ? `/v1/integrations/datadog/log-sources/${source.id}/funnel` : null;
    const funnel = funnelPath ? await callControlPlane<FunnelView>(funnelPath) : null;
    const failed = [drains, proposals, enforcing, integrations, sources, inventory, codeProposals, ...(funnel ? [funnel] : [])].find((r) => !r.ok);
    setData({
      sources: sources.ok ? sources.value.items : [],
      funnel: funnel?.ok ? funnel.value : null,
      funnelSource: drain ? `${drain.provider} drain ${drain.label}` : source ? `${source.provider} source ${source.label}` : null,
      inventory: inventory.ok ? inventory.value : null,
      codeProposals: codeProposals.ok ? codeProposals.value.items : [],
      drains: drains.ok ? drains.value.items : [],
      proposals: proposals.ok ? proposals.value.items : [],
      enforcing: enforcing.ok ? enforcing.value.items : [],
      vercel: integrations.ok ? integrations.value.vercel : null,
      error: failed && !failed.ok ? failed.error : null,
    });
  }, [applicationId]);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 10_000);
    return () => clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (!applicationId) {
      setStream("closed");
      return;
    }
    const source = new EventSource(`/api/events?applicationId=${encodeURIComponent(applicationId)}`);
    source.onopen = () => setStream("open");
    source.onerror = () => setStream(source.readyState === EventSource.CLOSED ? "closed" : "connecting");
    const onEvent = (msg: MessageEvent<string>) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(msg.data);
      } catch {
        return;
      }
      if (!isRec(parsed) || typeof parsed.type !== "string" || typeof parsed.at !== "number") return;
      const rows = rowsOf(parsed.type, str(parsed, "id") ?? `${parsed.type}:${parsed.at}`, parsed.at, rec(parsed.data));
      if (parsed.type === "log-drain.batch") {
        const latest = lastLoggedStatus(rec(parsed.data));
        if (latest) setLogged(latest);
      }
      if (rows.length === 0) return;
      setFeed((prev) => [...rows, ...prev].slice(0, MAX_FEED_ROWS));
      // A burst of batches becomes one refresh of the centre panel.
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      refreshTimer.current = setTimeout(() => void refresh(), 400);
    };
    for (const type of SECURITY_EVENT_TYPES) source.addEventListener(type, onEvent);
    return () => source.close();
  }, [applicationId, refresh]);

  async function act(id: string, action: () => Promise<Result<true, string>>) {
    setBusy(id);
    setActionError(null);
    const result = await action();
    if (!result.ok) setActionError({ id, text: result.error });
    setBusy(null);
    void refresh();
  }

  function externalBadges(external: ExternalState[]) {
    if (external.length === 0) {
      return <span className="faint small">{data.vercel?.connected ? "Not sent to the firewall yet." : "No firewall connected: this rule exists only in Immune."}</span>;
    }
    return external.map((x) => (
      <div key={x.provider} className="stack sm">
        <div className="row">
          <span className={`badge mono ${externalTone(x.status) === "neutral" ? "" : externalTone(x.status)}`}>{x.provider} · {x.status}</span>
          <span className="mono faint">{x.resourceId ? `rule ${x.resourceId}` : "no rule id"}</span>
          <span className="faint small">{fmtAgo(x.at)}</span>
          {x.status === "pending-approval" && x.approvalId ? (
            <button type="button" className="btn sm" disabled={busy !== null} onClick={() => { const approvalId = x.approvalId; if (approvalId) void act(approvalId, () => approveDeployment(approvalId)); }}>
              {busy === x.approvalId ? "Deploying…" : "Approve firewall deployment"}
            </button>
          ) : null}
        </div>
        {x.reasons?.length ? <span className="faint small">{x.reasons.join("; ")}</span> : null}
        {actionError && actionError.id === x.approvalId ? <span className="action-error">{actionError.text}</span> : null}
      </div>
    ));
  }

  function proposalCard(p: LogDrainProposal) {
    const { observed, baseline } = p.evidence;
    const canActivate = CAN_ACTIVATE.has(p.policy.status);
    const reviewWarning = p.suggestedAction === "challenge" ? "The detector suggested a challenge; there is no challenge action, so this would be a hard block." : "The detector suggested logging only; this origin looks like normal traffic.";
    return (
      <div key={p.id} className="callout" style={{ borderLeftColor: p.policy.status === "ENFORCING" ? "var(--ok)" : p.requiresReview ? "var(--warn)" : "var(--danger)" }}>
        <div className="row between">
          <Link className="link" href={`/policies/${p.policyId}`} style={{ fontWeight: 600 }}>{p.policy.title}</Link>
          <span className={`badge mono ${p.policy.status === "ENFORCING" ? "ok" : p.policy.status === "DRAFT" ? "accent" : ""}`}>{p.policy.status}</span>
        </div>
        <div className="row" style={{ marginTop: 6 }}>
          <span className="badge mono">{ORIGIN_LABEL[p.kind]}: {p.value || "(none)"}</span>
          <span className="badge mono">{p.policy.action.type}{p.policy.scope.routes?.length ? ` on ${p.policy.scope.routes.join(", ")}` : " on every route"}</span>
          <span className="faint small">suggested: {p.suggestedAction}</span>
        </div>
        <p className="dim small" style={{ margin: "8px 0" }}>{p.rationale}</p>
        <dl className="kv small" style={{ gridTemplateColumns: "110px minmax(0,1fr)", gap: "3px 10px" }}>
          <dt>Window</dt><dd className="mono">{fmtClock(p.evidence.windowStart)}–{fmtClock(p.evidence.windowEnd)}Z</dd>
          <dt>Observed</dt><dd className="mono">{fmtNum(observed.requests)} of {fmtNum(observed.total)} requests ({fmtPct(observed.share, 1)}) · {fmtPct(observed.errorRatio, 0)} errors · {fmtPct(observed.sensitiveRatio, 0)} sensitive paths</dd>
          <dt>Baseline</dt><dd className="mono">{fmtPct(baseline.share, 1)} share over {baseline.windows} windows · {fmtPct(baseline.overallErrorRatio, 1)} errors · {fmtPct(baseline.overallSensitiveRatio, 1)} sensitive paths overall</dd>
          <dt>Sample</dt><dd className="mono">{fmtNum(p.evidence.sampleCount)} requests · rules {p.rules.join(", ")} · seen in {p.occurrences} window{p.occurrences === 1 ? "" : "s"}</dd>
        </dl>
        {p.requiresReview && canActivate ? <p className="small" style={{ color: "var(--warn)", margin: "8px 0 0" }}>Needs review. {reviewWarning}</p> : null}
        <div className="row" style={{ marginTop: 10 }}>
          {canActivate ? (
            <button type="button" className="btn primary sm" disabled={busy !== null} onClick={() => { if (!p.requiresReview || window.confirm(`${reviewWarning}\n\nEnforce "${p.policy.title}" anyway?`)) void act(p.id, () => approveAndEnforce(p.policyId, p.applicationId)); }}>
              {busy === p.id ? "Approving…" : "Approve and enforce"}
            </button>
          ) : null}
          {p.policy.status === "ENFORCING" || p.external.length > 0 ? externalBadges(p.external) : null}
        </div>
        {actionError && actionError.id === p.id ? <span className="action-error">{actionError.text}</span> : null}
      </div>
    );
  }

  const proposedIds = new Set([...data.proposals.map((p) => p.policyId), ...data.codeProposals.flatMap((p) => [p.policyId, p.revisionPolicyId])]);
  const otherRules = data.enforcing.filter((p) => !proposedIds.has(p.id));

  return (
    <div className="tri">
      <section className="panel tri-panel">
        <div className="panel-head">
          <h3>Application</h3>
          {target ? <a className="faint small mono" href={target.url} target="_blank" rel="noreferrer">{target.url.replace(/^https?:\/\//, "")} ↗</a> : null}
        </div>
        {!target ? (
          <div className="panel-body"><span className="faint">No target application configured. Set <span className="mono">IMMUNE_DEMO_TARGET_URL</span> for the dashboard.</span></div>
        ) : (
          <>
            {target.blockedBy || target.unreachable ? (
              <div className="panel-body stack">
                <span className="dim">{target.unreachable ? `The dashboard could not reach the application (${target.unreachable}).` : `The application does not allow being shown inside another page (${target.blockedBy}).`}</span>
                <a className="btn sm" href={target.url} target="_blank" rel="noreferrer" style={{ alignSelf: "flex-start" }}>Open in another tab ↗</a>
              </div>
            ) : (
              <iframe className="tri-frame" src={target.url} title="Target application" sandbox="allow-scripts allow-same-origin" referrerPolicy="no-referrer" />
            )}
            <dl className="kv small panel-body" style={{ gridTemplateColumns: "150px minmax(0,1fr)", gap: "3px 10px", borderTop: "1px solid var(--border)" }}>
              <dt>Dashboard request</dt><dd className="mono">{target.status === null ? "no response" : `GET → ${target.status}`} · {fmtClock(target.checkedAt)} (page load)</dd>
              <dt>Last ingested log line</dt><dd className="mono">{logged ? `${logged.method} ${logged.path} → ${logged.status} · ${fmtClock(logged.at)}` : "none since this page opened"}</dd>
            </dl>
          </>
        )}
      </section>

      <section className="panel tri-panel">
        <div className="panel-head">
          <h3>Firewall</h3>
          {data.vercel?.connected ? <span className="badge ok">Vercel Firewall connected</span> : <span className="badge">no firewall connected</span>}
        </div>
        <div className="panel-body tri-scroll stack">
          {data.error ? <span className="action-error" role="alert">{data.error}</span> : null}
          {data.vercel?.error ? <span className="action-error">Vercel: {data.vercel.error}</span> : null}
          {!data.vercel?.connected ? <span className="faint small">Without a connected firewall an enforced rule is recorded in Immune and nothing is deployed. Connect one under <Link className="link" href="/integrations">Integrations</Link>.</span> : null}

          <div>
            <div className="question">Log sources</div>
            <LogSourcesSection drains={data.drains} sources={data.sources} />
          </div>

          <CodeInventorySection
            inventory={data.inventory}
            proposals={data.codeProposals}
            busy={busy}
            errorFor={(id) => (actionError && actionError.id === id ? actionError.text : null)}
            onEnforce={(actionId, policyId) => { if (applicationId) void act(actionId, () => approveAndEnforce(policyId, applicationId)); }}
            externalBadges={(p) => externalBadges(p.external)}
          />

          <div>
            <div className="question">Rules proposed from traffic</div>
            {data.proposals.length === 0 ? <span className="faint">No unusual origin has been detected. A proposal appears here when a window of traffic deviates from the baseline.</span> : <div className="stack">{data.proposals.map(proposalCard)}</div>}
          </div>

          <div>
            <div className="question">Funnel</div>
            <FunnelSection funnel={data.funnel} sourceLabel={data.funnelSource} />
          </div>

          {otherRules.length > 0 ? (
            <div>
              <div className="question">Other enforcing rules</div>
              <div className="stack sm">
                {otherRules.map((p) => (
                  <div key={p.id} className="stack sm">
                    <div className="row"><span className="badge mono ok">{p.status}</span><Link className="link" href={`/policies/${p.id}`}>{p.title}</Link></div>
                    <div className="row">{externalBadges(p.external)}</div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      </section>

      <section className="panel tri-panel">
        <div className="panel-head">
          <h3>Live logs</h3>
          <span className="faint small row tight"><span className={`dot ${stream === "open" ? "ok" : stream === "connecting" ? "warn" : "danger"}`} />{stream === "open" ? "streaming" : stream === "connecting" ? "connecting" : "stream unavailable"}</span>
        </div>
        <div className="tri-scroll">
          {feed.length === 0 ? <div className="panel-body"><span className="faint">Nothing ingested since this page opened. Each batch the drain delivers shows its last lines here.</span></div> : (
            <div className="feed tri-feed" aria-live="polite">
              {feed.map((r) => <div key={r.id} className="feed-row"><span className="faint">{fmtClock(r.at)}</span><span className={`outcome ${r.tone === "neutral" ? "" : r.tone}`}>{r.label}</span><span className="dim" style={{ overflowWrap: "anywhere" }}>{r.text}</span></div>)}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
