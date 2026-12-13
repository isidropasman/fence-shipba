"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { fmtAgo, fmtClock, fmtNum, fmtPct } from "@/lib/format";
import type { CodeEndpointRef, CodeInventoryView, CodeProposal, DatadogSourceView, FunnelView, LogDrainView } from "@/lib/types";

const DIFF_ROWS_SHOWN = 6;
const REVIEW_ROWS_SHOWN = 6;
const RULE_ROWS_SHOWN = 4;
const KIND_LABEL: Record<CodeProposal["kind"], string> = { "method-allowlist": "Methods", "content-type-allowlist": "Content-Type", "require-credentials": "Credentials", "unlisted-route": "Unlisted routes" };
const CAN_ACTIVATE = new Set(["DRAFT", "VALIDATION_FAILED", "VALIDATED", "PENDING_APPROVAL", "APPROVED", "SHADOW"]);

function DiffList({ label, tone, items, total }: { label: string; tone: "ok" | "danger" | "warn"; items: CodeEndpointRef[]; total: number }) {
  if (total === 0) return null;
  return (
    <div className="stack sm">
      {items.slice(0, DIFF_ROWS_SHOWN).map((e) => (
        <div key={`${label}:${e.method}:${e.route}:${(e.changes ?? []).join("|")}`} className="row">
          <span className={`badge mono ${tone}`}>{label}</span>
          <span className="mono small">{e.method} {e.route}</span>
          <span className="faint small">{e.changes?.length ? e.changes.join("; ") : `${e.file}:${e.line}`}</span>
        </div>
      ))}
      {total > DIFF_ROWS_SHOWN ? <span className="faint small">+{total - DIFF_ROWS_SHOWN} more {label}</span> : null}
    </div>
  );
}

interface CodeSectionProps {
  inventory: CodeInventoryView | null;
  proposals: CodeProposal[];
  busy: string | null;
  errorFor(id: string): string | null;
  onEnforce(actionId: string, policyId: string): void;
  externalBadges(proposal: CodeProposal): ReactNode;
}

export function CodeInventorySection({ inventory, proposals, busy, errorFor, onEnforce, externalBadges }: CodeSectionProps) {
  const last = inventory?.lastPublish ?? null;
  const current = inventory?.current ?? null;
  const drafted = proposals.filter((p) => p.deployable);
  const recommendations = proposals.filter((p) => !p.deployable);
  return (
    <div>
      <div className="question">Code inventory</div>
      {!current || !last ? (
        <span className="faint">No manifest published for this application. <span className="mono">immune-inventory publish</span> from CI sends the endpoints found in the repository.</span>
      ) : (
        <div className="stack">
          <div className="row">
            <span className="badge mono accent">{current.commit.slice(0, 10)}</span>
            <span className="mono dim small">{current.repository} · {current.ref.replace(/^refs\/heads\//, "")}</span>
            <span className="mono dim small">{fmtNum(current.manifest.endpoints.length)} endpoints</span>
            <span className="faint small">received {fmtAgo(current.receivedAt)}</span>
            {current.manifest.stats.truncated ? <span className="badge warn">scan truncated</span> : null}
            {!last.applied ? <span className="badge warn">last publish ({last.commit.slice(0, 10)}) was older and was not applied</span> : null}
          </div>
          {last.diff.counts.added + last.diff.counts.removed + last.diff.counts.changed === 0 ? (
            <span className="faint small">The last push changed no endpoint.</span>
          ) : (
            <div className="stack sm">
              <span className="faint small">Last push: {last.diff.counts.added} added · {last.diff.counts.removed} removed · {last.diff.counts.changed} changed</span>
              <DiffList label="added" tone="ok" items={last.diff.added} total={last.diff.counts.added} />
              <DiffList label="removed" tone="danger" items={last.diff.removed} total={last.diff.counts.removed} />
              <DiffList label="changed" tone="warn" items={last.diff.changed} total={last.diff.counts.changed} />
            </div>
          )}

          {drafted.length === 0 ? <span className="faint small">The manifest justifies no deployable rule.</span> : (
            <div className="stack sm">
              {drafted.map((p) => {
                const policy = p.policy;
                if (!policy) return null;
                const replacement = p.revisionPolicy;
                const target = p.stale && replacement && CAN_ACTIVATE.has(replacement.status) ? replacement : !p.stale && CAN_ACTIVATE.has(policy.status) ? policy : null;
                const edgeOk = p.edge ? p.edge.vercel || p.edge.cloudflare : false;
                return (
                  <div key={p.id} className="callout" style={{ borderLeftColor: p.stale ? "var(--danger)" : policy.status === "ENFORCING" ? "var(--ok)" : "var(--accent)" }}>
                    <div className="row between">
                      <Link className="link" href={`/policies/${policy.id}`} style={{ fontWeight: 600 }}>{policy.title}</Link>
                      <span className={`badge mono ${policy.status === "ENFORCING" ? "ok" : policy.status === "DRAFT" ? "accent" : ""}`}>{policy.status}</span>
                    </div>
                    <div className="row" style={{ marginTop: 6 }}>
                      <span className="badge mono">deny {(policy.scope.methods ?? []).join(", ")}</span>
                      <span className="badge mono">{p.route}</span>
                      <span className="faint small">{p.rule.source.file}:{p.rule.source.line} · confidence {p.rule.confidence}</span>
                      {p.edge ? <span className={`badge mono ${edgeOk ? "" : "warn"}`}>{edgeOk ? `edge: ${[p.edge.vercel ? "vercel" : null, p.edge.cloudflare ? "cloudflare" : null].filter(Boolean).join(", ")}` : "not representable at the edge"}</span> : null}
                    </div>
                    {p.edge && p.edge.reasons.length > 0 ? <span className="faint small">{p.edge.reasons.join("; ")}</span> : null}
                    {p.stale ? (
                      <p className="small" style={{ color: "var(--danger)", margin: "8px 0 0" }}>
                        Out of date with the code. {p.staleReason}
                        {replacement ? <> Replacement: <Link className="link" href={`/policies/${replacement.id}`}>deny {(replacement.scope.methods ?? []).join(", ")}</Link> ({replacement.status}).</> : null}
                      </p>
                    ) : null}
                    <div className="row" style={{ marginTop: 10 }}>
                      {target ? (
                        <button type="button" className="btn primary sm" disabled={busy !== null} onClick={() => onEnforce(p.id, target.id)}>
                          {busy === p.id ? "Approving…" : p.stale ? "Approve replacement and enforce" : "Approve and enforce"}
                        </button>
                      ) : null}
                      {policy.status === "ENFORCING" || p.external.length > 0 ? externalBadges(p) : null}
                    </div>
                    {errorFor(p.id) ? <span className="action-error">{errorFor(p.id)}</span> : null}
                  </div>
                );
              })}
            </div>
          )}

          {recommendations.length > 0 ? (
            <details>
              <summary className="faint small" style={{ cursor: "pointer" }}>{recommendations.length} recommendation{recommendations.length === 1 ? "" : "s"} that cannot be deployed today</summary>
              <div className="stack sm" style={{ marginTop: 6 }}>
                {recommendations.map((p) => (
                  <div key={p.id} className="stack sm">
                    <div className="row">
                      <span className="badge mono">{KIND_LABEL[p.kind]}</span>
                      <span className="mono small">{p.route}</span>
                      {p.rule.methods?.length ? <span className="faint small">{p.rule.methods.join(", ")}</span> : null}
                    </div>
                    <span className="faint small">{p.reason ?? "No reason recorded."}</span>
                  </div>
                ))}
              </div>
            </details>
          ) : null}
        </div>
      )}
    </div>
  );
}

const PULL_TONE: Record<DatadogSourceView["pull"]["status"], string> = { ok: "ok", "never-run": "", error: "danger", "rate-limited": "warn" };

export function LogSourcesSection({ drains, sources }: { drains: LogDrainView[]; sources: DatadogSourceView[] }) {
  if (drains.length === 0 && sources.length === 0) return <span className="faint">No log source registered for this application.</span>;
  return (
    <div className="stack sm">
      {drains.map((drain) => {
        const warm = drain.baseline.windowsLearned >= drain.baseline.windowsRequired;
        return (
          <div key={drain.id} className="row">
            <span className="badge mono">{drain.provider} · push</span>
            <span className={`badge mono ${warm ? "ok" : "warn"}`}>baseline {drain.baseline.windowsLearned}/{drain.baseline.windowsRequired} windows</span>
            <span className="mono dim small">{fmtNum(drain.counters.entriesAccepted)} entries · {fmtNum(drain.counters.batches)} batches · {fmtNum(drain.counters.entriesSkipped)} skipped</span>
            <span className="faint small">{drain.detector.windowSeconds}s windows · proposes {drain.detector.proposeKinds.join(", ")}</span>
            <span className="faint small">last batch {fmtAgo(drain.lastReceivedAt)}</span>
          </div>
        );
      })}
      {sources.map((source) => (
        <div key={source.id} className="stack sm">
          <div className="row">
            <span className="badge mono">{source.provider} · pull</span>
            <span className={`badge mono ${PULL_TONE[source.pull.status]}`}>{source.pull.status}</span>
            <span className="mono dim small">{fmtNum(source.counters.entriesAccepted)} entries · {fmtNum(source.counters.batches)} batches · {fmtNum(source.counters.entriesSkipped)} skipped</span>
            <span className="faint small">{source.datadog ? `${source.datadog.site} · ${source.datadog.query}` : "configuration missing"}</span>
            <span className="faint small">last pull {fmtAgo(source.pull.lastPullAt)} · next {fmtAgo(source.pull.nextPullAt)}</span>
          </div>
          {source.pull.lastError ? <span className="action-error">{source.pull.lastError.code}{source.pull.lastError.status ? ` ${source.pull.lastError.status}` : ""}: {source.pull.lastError.detail} ({source.pull.consecutiveFailures} in a row)</span> : null}
        </div>
      ))}
    </div>
  );
}

function topEntries(record: Record<string, number>): string {
  const entries = Object.entries(record);
  if (entries.length === 0) return "none";
  const shown = entries.slice(0, RULE_ROWS_SHOWN).map(([key, n]) => `${key} ${fmtNum(n)}`);
  return entries.length > RULE_ROWS_SHOWN ? `${shown.join(" · ")} · +${entries.length - RULE_ROWS_SHOWN} more` : shown.join(" · ");
}

function Floor({ n, title, value, tone, detail }: { n: number; title: string; value: string; tone: string; detail: string }) {
  return (
    <div className="callout" style={{ borderLeftColor: tone }}>
      <span className="faint small">Floor {n} · {title}</span>
      <span className="mono" style={{ fontSize: 18, fontWeight: 600 }}>{value}</span>
      <span className="faint small" style={{ overflowWrap: "anywhere" }}>{detail}</span>
    </div>
  );
}

export function FunnelSection({ funnel, sourceLabel }: { funnel: FunnelView | null; sourceLabel: string | null }) {
  if (!funnel) return <span className="faint">{sourceLabel ? "The funnel of this log source could not be read." : "The funnel classifies what a log source delivers; none is registered."}</span>;
  const c = funnel.cumulative;
  const profile = funnel.profile;
  const share = (n: number) => (c.total === 0 ? "0%" : fmtPct(n / c.total, 1));
  return (
    <div className="stack sm">
      <div className="row">
        <span className="mono dim small">{fmtNum(c.total)} requests classified · {sourceLabel}</span>
        {profile ? (
          <span className={`badge mono ${profile.source === "code" ? "accent" : ""}`}>
            profile: {profile.source === "code" ? `code ${profile.commit.slice(0, 10)}` : "learned from logs"} · {profile.endpoints} route{profile.endpoints === 1 ? "" : "s"} · {profile.coverage}
          </span>
        ) : <span className="badge mono">no profile yet</span>}
        {!funnel.readable ? <span className="badge warn">stored funnel state unreadable</span> : null}
      </div>
      {c.total === 0 ? <span className="faint small">Nothing classified yet: the counters fill as batches arrive.</span> : (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 8 }}>
            <Floor n={1} title="signatures and bans" value={`${fmtNum(c.stage1.blocked)} blocked · ${share(c.stage1.blocked)}`} tone="var(--danger)" detail={topEntries(c.stage1.byRule)} />
            <Floor n={2} title="application profile" value={`${fmtNum(c.stage2.allowed)} expected · ${fmtNum(c.stage2.flagged)} flagged`} tone="var(--ok)" detail={topEntries(c.stage2.byReason)} />
            <Floor n={3} title="to a person" value={`${fmtNum(c.stage3.review)} review · ${fmtPct(c.reviewRate, 1)}`} tone="var(--warn)" detail={topEntries(c.stage3.byReason)} />
          </div>
          <span className="faint small">
            Resolved without a person: {fmtPct(1 - c.reviewRate, 1)} of {fmtNum(c.total)}. Last {funnel.recent.windows} window{funnel.recent.windows === 1 ? "" : "s"} of {funnel.recent.windowSeconds / 60} min: {fmtNum(funnel.recent.total)} requests, {fmtPct(funnel.recent.reviewRate, 1)} to review. A classification only: nothing is blocked from here.
          </span>
        </>
      )}
      {funnel.inactive.length > 0 ? (
        <details>
          <summary className="faint small" style={{ cursor: "pointer" }}>{funnel.inactive.length} rule{funnel.inactive.length === 1 ? "" : "s"} cannot trigger with this source: a zero there is not "nothing happened"</summary>
          <div className="stack sm" style={{ marginTop: 6 }}>
            {funnel.inactive.map((r) => <span key={`${r.stage}:${r.rule}`} className="faint small"><span className="mono">floor {r.stage} · {r.rule}</span>: {r.why}</span>)}
          </div>
        </details>
      ) : null}
      {funnel.review.length > 0 ? (
        <div className="stack sm">
          <span className="faint small">Last requests sent to review</span>
          {funnel.review.slice(0, REVIEW_ROWS_SHOWN).map((r) => (
            <div key={`${r.at}:${r.method}:${r.path}:${r.network}`} className="row">
              <span className="faint small">{fmtClock(r.at)}</span>
              <span className="badge mono warn">{r.reason}</span>
              <span className="mono small" style={{ overflowWrap: "anywhere" }}>{r.method} {r.path} → {r.status}</span>
              <span className="faint small">{r.network ?? "unknown network"}</span>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}
