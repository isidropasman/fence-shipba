"use client";

import type { PolicyProposal } from "@immune/policy-schema";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { callControlPlane } from "@/lib/browser-api";
import { describeAction, describeCondition } from "@/lib/policy-view";
import type { SimulateResponse, TranslateResponse } from "@/lib/types";
import { BacktestView } from "./backtest";

export function SimulateButton({ policyId, primary }: { policyId: string; primary?: boolean }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SimulateResponse | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    const res = await callControlPlane<SimulateResponse>(`/v1/policies/${policyId}/simulate`, { method: "POST", body: {} });
    setBusy(false);
    if (res.ok) setResult(res.value);
    else setError(res.error);
  }

  return (
    <span style={{ display: "inline-grid", gap: 8 }}>
      <span>
        <button type="button" className={primary ? "btn sm primary" : "btn sm"} onClick={run} disabled={busy}>
          {busy ? "Simulating…" : "Simulate"}
        </button>
      </span>
      {error ? <span className="action-error">{error}</span> : null}
      {result ? (
        <div className="panel pad" style={{ minWidth: 320 }}>
          <div className="faint small" style={{ marginBottom: 6 }}>Simulation against stored history · nothing was enforced</div>
          {result.backtest ? <BacktestView report={result.backtest} /> : <span className="dim">Simulation is not available: {result.limitations.join(" ") || "no stored events or the verification engine is not loaded."}</span>}
          {result.backtest ? result.limitations.map((l) => <div key={l} className="faint small">Limitation: {l}</div>) : null}
        </div>
      ) : null}
    </span>
  );
}

export function BatchApprove({ approvals }: { approvals: { id: string; actionHash: string }[] }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  async function run() {
    if (!window.confirm(`Approve ${approvals.length} observational rule(s)? They only observe or alert; none of them blocks traffic.`)) return;
    setBusy(true);
    const failures: string[] = [];
    for (const a of approvals) {
      const res = await callControlPlane(`/v1/approvals/${a.id}/approve`, { method: "POST", body: { actionHash: a.actionHash } });
      if (!res.ok) failures.push(res.error);
    }
    setBusy(false);
    setNote(failures.length === 0 ? `Approved ${approvals.length}.` : `${approvals.length - failures.length} approved, ${failures.length} failed: ${failures[0]}`);
    router.refresh();
  }

  return (
    <span style={{ display: "inline-grid" }}>
      <button type="button" className="btn sm" onClick={run} disabled={busy || approvals.length === 0}>
        {busy ? "Approving…" : `Approve ${approvals.length} observational`}
      </button>
      {note ? <span className="action-ok">{note}</span> : null}
    </span>
  );
}

export function ExceptionBox({ applicationId }: { applicationId: string }) {
  const router = useRouter();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TranslateResponse | null>(null);
  const [impact, setImpact] = useState<SimulateResponse | null>(null);
  const [submitted, setSubmitted] = useState<string | null>(null);

  async function translate() {
    setBusy(true);
    setError(null);
    setResult(null);
    setImpact(null);
    setSubmitted(null);
    const res = await callControlPlane<TranslateResponse>("/v1/policies/exceptions/translate", { method: "POST", body: { applicationId, text } });
    if (!res.ok) {
      setBusy(false);
      setError(res.error);
      return;
    }
    setResult(res.value);
    if (res.value.policy) {
      const sim = await callControlPlane<SimulateResponse>(`/v1/policies/${res.value.policy.id}/simulate`, { method: "POST", body: {} });
      if (sim.ok) setImpact(sim.value);
    }
    setBusy(false);
    router.refresh();
  }

  async function discard(policyId: string) {
    const res = await callControlPlane(`/v1/policies/${policyId}/revoke`, { method: "POST", body: { reason: "exception draft discarded" } });
    if (!res.ok) setError(res.error);
    else {
      setResult(null);
      setImpact(null);
      router.refresh();
    }
  }

  async function submit(policyId: string) {
    setBusy(true);
    const validated = await callControlPlane(`/v1/policies/${policyId}/validate`, { method: "POST", body: {} });
    if (!validated.ok) {
      setBusy(false);
      setError(validated.error);
      return;
    }
    const res = await callControlPlane(`/v1/policies/${policyId}/submit`, { method: "POST", body: { note: `Exception from: ${text.slice(0, 200)}` } });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else {
      setSubmitted("Validated and submitted. It is in the approval queue; it changes nothing until approved.");
      router.refresh();
    }
  }

  const proposal: PolicyProposal | null = result?.proposal ?? null;
  return (
    <div className="panel" id="exception">
      <div className="panel-head">
        <h3>Describe a business exception</h3>
        <span className="faint small">Your text is never executed. It becomes a structured draft that you review below.</span>
      </div>
      <div className="panel-body stack">
        <textarea className="textarea" value={text} onChange={(e) => setText(e.target.value)} placeholder="Accountants perform large exports during the final three business days of each month." aria-label="Business exception in plain language" />
        <div className="row">
          <button type="button" className="btn sm primary" disabled={busy || text.trim().length < 8} onClick={translate}>
            {busy ? "Working…" : "Translate to a structured change"}
          </button>
          {error ? <span className="action-error">{error}</span> : null}
        </div>
        {result && !proposal ? (
          <div className="callout warn">
            <h4>No structured change could be produced</h4>
            <p>Provider <span className="mono">{result.provider}</span> could not translate this statement. {result.limitations.join(" ")}</p>
          </div>
        ) : null}
        {result && proposal ? (
          <div className="stack">
            <div className="callout accent">
              <h4>Exact proposed change · draft, not enforced</h4>
              <p>Translated by <span className="mono">{result.provider}</span>{result.policy ? <> into draft policy <span className="mono">{result.policy.id}</span></> : null}.</p>
            </div>
            <dl className="kv">
              <dt>Title</dt><dd>{proposal.title}</dd>
              <dt>Category</dt><dd className="mono">{proposal.category}</dd>
              <dt>Response</dt><dd className="mono">{describeAction(proposal.action)}</dd>
              <dt>Applies when</dt><dd className="mono">{describeCondition(proposal.conditions)}</dd>
              <dt>Scope</dt><dd className="mono">{JSON.stringify(proposal.scope)}</dd>
              <dt>Explanation</dt><dd>{proposal.explanation}</dd>
            </dl>
            <pre className="code">{JSON.stringify(proposal, null, 2)}</pre>
            {result.limitations.map((l) => <span key={l} className="faint small">Limitation: {l}</span>)}
            <div className="panel pad">
              <div className="faint small" style={{ marginBottom: 6 }}>Estimated historical impact</div>
              {impact?.backtest ? <BacktestView report={impact.backtest} /> : <span className="dim">Not available{impact ? `: ${impact.limitations.join(" ") || "no stored events to replay."}` : " — the simulation did not run."}</span>}
            </div>
            {result.policy && !submitted ? (
              <div className="row">
                <button type="button" className="btn sm primary" disabled={busy} onClick={() => result.policy && submit(result.policy.id)}>Validate and submit for approval</button>
                <button type="button" className="btn sm" disabled={busy} onClick={() => result.policy && discard(result.policy.id)}>Discard draft</button>
              </div>
            ) : null}
            {submitted ? <span className="action-ok">{submitted}</span> : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function PolicyEditor({ policyId, initial }: { policyId: string; initial: PolicyProposal }) {
  const router = useRouter();
  const [text, setText] = useState(JSON.stringify(initial, null, 2));
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function save() {
    let proposal: unknown;
    try {
      proposal = JSON.parse(text);
    } catch {
      setNote({ ok: false, text: "Not valid JSON." });
      return;
    }
    setBusy(true);
    const res = await callControlPlane(`/v1/policies/${policyId}`, { method: "PATCH", body: { proposal } });
    setBusy(false);
    setNote(res.ok ? { ok: true, text: "Saved as a new draft revision. Validate and simulate it before submitting." } : { ok: false, text: res.error });
    if (res.ok) router.refresh();
  }

  return (
    <div className="stack sm">
      <textarea className="textarea mono" style={{ minHeight: 320 }} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} aria-label="Policy proposal JSON" />
      <div className="row">
        <button type="button" className="btn sm primary" onClick={save} disabled={busy}>{busy ? "Saving…" : "Save draft revision"}</button>
        {note ? <span className={note.ok ? "action-ok" : "action-error"}>{note.text}</span> : null}
      </div>
      <span className="faint small">The control plane re-validates this against the policy schema and the static validator; an edit bumps the revision and invalidates any pending approval.</span>
    </div>
  );
}
