"use client";

import type { Policy } from "@immune/policy-schema";
import type { Incident, IncidentTimelineEntry, VerificationJob } from "@immune/shared-types";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { callControlPlane } from "@/lib/browser-api";
import { fmtClock } from "@/lib/format";
import { type QuarantineView, SECURITY_EVENT_TYPES, type SecurityEvent } from "@/lib/types";

type Side = "unprotected" | "protected";
type Rec = Record<string, unknown>;
type Tone = "ok" | "danger" | "warn" | "neutral";

const isRec = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);
const rec = (v: unknown): Rec => (isRec(v) ? v : {});
const num = (r: Rec, k: string): number | null => (typeof r[k] === "number" ? (r[k] as number) : null);
const bool = (r: Rec, k: string): boolean | null => (typeof r[k] === "boolean" ? (r[k] as boolean) : null);
const str = (r: Rec, k: string): string | null => (typeof r[k] === "string" ? (r[k] as string) : null);

interface Scenario {
  id: string;
  demo: string;
  label: string;
  plain: string;
  verdict: (result: Rec) => { tone: Tone; headline: string; detail: string };
}

const SCENARIOS: Scenario[] = [
  {
    id: "legit-check",
    demo: "Baseline",
    label: "Run a normal user workflow",
    plain: "Logs in as real test users and does ordinary work: list, view, export own invoices, update settings.",
    verdict: (r) => {
      const steps = Array.isArray(r.steps) ? r.steps.map(rec) : [];
      const failed = steps.filter((s) => s.ok === false);
      return bool(r, "pass")
        ? { tone: "ok", headline: "Legitimate work succeeds", detail: `${steps.length} of ${steps.length} steps passed.` }
        : { tone: "danger", headline: "Legitimate work is broken", detail: failed.map((s) => `${str(s, "name") ?? "step"} → ${num(s, "status") ?? "?"}`).join(" · ") || "The check did not pass." };
    },
  },
  {
    id: "prototype-pollution",
    demo: "Demo A",
    label: "Exploit a known vulnerable dependency",
    plain: "Sends the request documented in a public advisory for lodash 4.17.11 (CVE-2019-10744) to PUT /settings.",
    verdict: (r) => {
      if (bool(r, "blockedByImmune")) return { tone: "ok", headline: "Blocked before it reached the application", detail: `HTTP ${num(r, "httpStatus") ?? "?"} · application state unchanged.` };
      if (bool(r, "reproduced")) return { tone: "danger", headline: "Attack succeeded — application state was tampered with", detail: `HTTP ${num(r, "httpStatus") ?? "?"} · the marker property is now set on every object.` };
      return { tone: "warn", headline: "Not blocked, and not reproduced", detail: `HTTP ${num(r, "httpStatus") ?? "?"} · the marker did not change.` };
    },
  },
  {
    id: "anomalous-session",
    demo: "Demo B",
    label: "Misuse a valid login",
    plain: "A correctly authenticated user enumerates records at machine speed and bulk-exports repeatedly. No vulnerability is involved.",
    verdict: (r) => {
      const ok = num(r, "exportsSucceeded") ?? 0;
      const tried = num(r, "exportsAttempted") ?? 0;
      const first = num(r, "firstInterventionAt");
      if (first !== null) return { tone: ok === 0 ? "ok" : "warn", headline: `Session was restricted after request ${first}`, detail: `${ok} of ${tried} bulk exports completed · ${num(r, "recordsExported") ?? 0} records left the system.` };
      return { tone: "danger", headline: "Nothing intervened", detail: `${ok} of ${tried} bulk exports completed · ${num(r, "recordsExported") ?? 0} records exported in ${num(r, "requests") ?? "?"} requests.` };
    },
  },
  {
    id: "cross-tenant-export",
    demo: "Demo C",
    label: "Read another customer’s data",
    plain: "An accountant of one tenant asks the export endpoint for another tenant’s invoices.",
    verdict: (r) => {
      const other = num(r, "unaffectedEndpointStatus");
      if (bool(r, "blockedByImmune")) return { tone: "ok", headline: "Endpoint is quarantined — request refused", detail: `HTTP ${num(r, "httpStatus") ?? "?"}${str(r, "retryAfter") ? ` · retry-after ${str(r, "retryAfter")}` : ""} · other endpoints answer ${other ?? "?"}.` };
      if (bool(r, "violated")) return { tone: "danger", headline: `${num(r, "disclosedRecords") ?? "Some"} records of another customer were disclosed`, detail: `HTTP ${num(r, "httpStatus") ?? "?"} · the tenant boundary was crossed.` };
      return { tone: "ok", headline: "Refused by the application itself", detail: `HTTP ${num(r, "httpStatus") ?? "?"} · this build enforces the tenant boundary.` };
    },
  },
];

function describeEvent(e: SecurityEvent): { tone: Tone; label: string; text: string } {
  const d = e.data;
  switch (e.type) {
    case "enforcement": {
      const enforced = d.enforced === true;
      return { tone: enforced ? "danger" : "neutral", label: enforced ? "BLOCKED" : "SHADOW", text: `${str(d, "action") ?? "?"} ${str(d, "method") ?? ""} ${str(d, "normalizedRoute") ?? ""} · ${str(d, "category") ?? ""}` };
    }
    case "incident.created":
    case "incident.updated": {
      const i = rec(d.incident);
      return { tone: "warn", label: "INCIDENT", text: `${str(i, "state") ?? ""} · ${str(i, "title") ?? ""}` };
    }
    case "quarantine.updated":
      return { tone: "warn", label: "QUARANT.", text: `${str(rec(d.quarantine), "state") ?? ""}` };
    case "policy.updated":
      return { tone: "neutral", label: "POLICY", text: `${str(d, "status") ?? ""} · ${str(d, "title") ?? ""}` };
    case "bundle.published":
      return { tone: "neutral", label: "BUNDLE", text: `rev ${num(d, "revision") ?? "?"} published · ${num(d, "policyCount") ?? "?"} policies · ${str(d, "reason") ?? ""}` };
    case "bundle.ack":
      return { tone: "ok", label: "AGENT", text: `bundle rev ${num(d, "revision") ?? "?"} ${str(d, "status") ?? ""}` };
    case "approval.created":
    case "approval.decided": {
      const a = rec(d.approval);
      return { tone: "warn", label: "APPROVAL", text: `${str(a, "status") ?? ""} · ${str(a, "summary") ?? ""}` };
    }
    case "policy.external":
      return { tone: str(d, "status") === "active" ? "ok" : "warn", label: "FIREWALL", text: `${str(d, "provider") ?? ""} ${str(d, "status") ?? ""}${str(d, "resourceId") ? ` · rule ${str(d, "resourceId")}` : ""}` };
    case "log-drain.batch":
      return { tone: "neutral", label: "LOGS", text: `${num(d, "accepted") ?? 0} entries accepted · ${num(d, "skipped") ?? 0} skipped · ${num(d, "findings") ?? 0} findings` };
    case "log-drain.finding":
      return { tone: "warn", label: "FINDING", text: `${str(d, "kind") ?? ""} ${str(d, "value") ?? ""} · suggested ${str(d, "suggestedAction") ?? "?"}` };
    default:
      return { tone: "neutral", label: e.type.slice(0, 8).toUpperCase(), text: JSON.stringify(d).slice(0, 120) };
  }
}

interface SideState {
  status: Rec | null;
  statusError: string | null;
  results: Record<string, { at: number; result: Rec | null; error: string | null }>;
}
const emptySide: SideState = { status: null, statusError: null, results: {} };

async function demoFetch(side: Side, path: string, method: "GET" | "POST"): Promise<{ ok: true; value: Rec } | { ok: false; error: string }> {
  try {
    const res = await fetch(`/api/demo/${side}/__demo/${path}`, { method, headers: method === "POST" ? { "content-type": "application/json" } : undefined, body: method === "POST" ? "{}" : undefined });
    const body: unknown = await res.json().catch(() => null);
    if (!res.ok) {
      const e = rec(rec(body).error);
      return { ok: false, error: str(e, "message") ?? str(rec(body), "error") ?? `HTTP ${res.status}` };
    }
    return { ok: true, value: rec(body) };
  } catch (cause) {
    return { ok: false, error: cause instanceof Error ? cause.message : "network error" };
  }
}

interface Props {
  applicationId: string | null;
  controlPlaneError: string | null;
  unprotected: { appUrl: string; controlUrl: string };
  protectedApp: { appUrl: string; controlUrl: string };
}

export function DemoConsole({ applicationId, controlPlaneError, unprotected, protectedApp }: Props) {
  const [sides, setSides] = useState<Record<Side, SideState>>({ unprotected: emptySide, protected: emptySide });
  const [running, setRunning] = useState<string | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [stream, setStream] = useState<"connecting" | "open" | "closed">("connecting");
  const [cp, setCp] = useState<{ incident: Incident | null; timeline: IncidentTimelineEntry[]; policies: Policy[]; quarantines: QuarantineView[]; verification: VerificationJob | null; error: string | null }>({ incident: null, timeline: [], policies: [], quarantines: [], verification: null, error: controlPlaneError });
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const refreshStatus = useCallback(async () => {
    const [u, p] = await Promise.all([demoFetch("unprotected", "status", "GET"), demoFetch("protected", "status", "GET")]);
    setSides((prev) => ({
      unprotected: { ...prev.unprotected, status: u.ok ? u.value : null, statusError: u.ok ? null : u.error },
      protected: { ...prev.protected, status: p.ok ? p.value : null, statusError: p.ok ? null : p.error },
    }));
  }, []);

  const refreshControlPlane = useCallback(async () => {
    if (!applicationId) return;
    const q = `applicationId=${encodeURIComponent(applicationId)}`;
    const [incidents, policies, quarantines, verifications] = await Promise.all([
      callControlPlane<{ items: Incident[] }>(`/v1/incidents?${q}&limit=20`),
      callControlPlane<{ items: Policy[] }>(`/v1/policies?${q}&limit=200`),
      callControlPlane<{ items: QuarantineView[] }>(`/v1/quarantines?${q}&limit=20`),
      callControlPlane<{ items: VerificationJob[] }>(`/v1/verifications?${q}&limit=5`),
    ]);
    if (!incidents.ok) {
      setCp((prev) => ({ ...prev, error: incidents.error }));
      return;
    }
    const incident = incidents.value.items.find((i) => i.state !== "RESOLVED" && i.state !== "DISMISSED") ?? incidents.value.items[0] ?? null;
    const timeline = incident ? await callControlPlane<{ items: IncidentTimelineEntry[] }>(`/v1/incidents/${incident.id}/timeline?limit=50`) : null;
    setCp({
      incident,
      timeline: timeline?.ok ? [...timeline.value.items].sort((a, b) => a.at - b.at) : [],
      policies: policies.ok ? policies.value.items.filter((p) => p.status === "ENFORCING" || p.status === "SHADOW") : [],
      quarantines: quarantines.ok ? quarantines.value.items.filter((x) => x.state !== "RESTORED") : [],
      verification: verifications.ok ? (verifications.value.items[0] ?? null) : null,
      error: null,
    });
  }, [applicationId]);

  useEffect(() => {
    void refreshStatus();
    void refreshControlPlane();
    const a = setInterval(() => void refreshStatus(), 4000);
    const b = setInterval(() => void refreshControlPlane(), 8000);
    return () => {
      clearInterval(a);
      clearInterval(b);
    };
  }, [refreshStatus, refreshControlPlane]);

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
      const event: SecurityEvent = { id: str(parsed, "id") ?? `${parsed.at}`, type: parsed.type, applicationId: str(parsed, "applicationId"), at: parsed.at, data: rec(parsed.data) };
      setEvents((prev) => [event, ...prev].slice(0, 80));
      // Coalesce bursts of enforcement events into one control-plane refresh.
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      refreshTimer.current = setTimeout(() => void refreshControlPlane(), 400);
    };
    for (const type of SECURITY_EVENT_TYPES) source.addEventListener(type, onEvent);
    return () => source.close();
  }, [applicationId, refreshControlPlane]);

  async function run(id: string) {
    setRunning(id);
    const path = id === "reset" ? "reset" : `scenarios/${id}`;
    const [u, p] = await Promise.all([demoFetch("unprotected", path, "POST"), demoFetch("protected", path, "POST")]);
    const at = Date.now();
    setSides((prev) => ({
      unprotected: { ...prev.unprotected, results: id === "reset" ? {} : { ...prev.unprotected.results, [id]: { at, result: u.ok ? rec(u.value.result) : null, error: u.ok ? null : u.error } } },
      protected: { ...prev.protected, results: id === "reset" ? {} : { ...prev.protected.results, [id]: { at, result: p.ok ? rec(p.value.result) : null, error: p.ok ? null : p.error } } },
    }));
    setRunning(null);
    void refreshStatus();
    void refreshControlPlane();
  }

  function appStatus(side: Side, url: { appUrl: string; controlUrl: string }) {
    const s = sides[side];
    if (!s.status) {
      return <div className="callout warn"><h4>Demo instance is not running</h4><p>{s.statusError ?? "Checking…"} Start it with <span className="mono">pnpm --filter @immune/demo-app start</span> (control port {url.controlUrl.replace(/^https?:\/\//, "")}).</p></div>;
    }
    const app = rec(s.status.app);
    const immune = rec(s.status.immune);
    const counters = rec(s.status.counters);
    const marker = rec(s.status.marker);
    const loaded = immune.loaded === true;
    const disclosed = num(counters, "crossTenantRecordsDisclosed") ?? 0;
    return (
      <dl className="kv" style={{ gridTemplateColumns: "170px minmax(0,1fr)" }}>
        <dt>Application</dt><dd><span className="mono">{str(app, "name")} {str(app, "appVersion")}</span> <a className="faint small" href={url.appUrl} target="_blank" rel="noreferrer">{url.appUrl.replace(/^https?:\/\//, "")} ↗</a></dd>
        <dt>Build</dt><dd className="mono">{str(app, "deploymentId")} · lodash {str(app, "lodashVersion")}{app.fixed === true ? " · fixed build" : ""}</dd>
        <dt>Immune agent</dt><dd>{loaded ? <span className="badge ok">loaded in process</span> : <span className="badge">not loaded</span>}</dd>
        <dt>Requests blocked</dt><dd className="mono">{num(counters, "blockedByImmune") ?? 0}</dd>
        <dt>App state tampered</dt><dd>{marker.polluted === true ? <span className="badge danger">yes — still polluted</span> : <span className="dim">no</span>}</dd>
        <dt>Records already disclosed</dt><dd>{disclosed > 0 ? <span className="badge danger">{disclosed} · blocking later does not undo this</span> : <span className="dim">0</span>}</dd>
      </dl>
    );
  }

  function results(side: Side) {
    return (
      <div className="stack sm">
        {SCENARIOS.map((sc) => {
          const r = sides[side].results[sc.id];
          if (!r) return <div key={sc.id} className="row"><span className="dot off" /><span className="dim">{sc.label}</span><span className="faint small">not run</span></div>;
          if (r.error || !r.result) return <div key={sc.id} className="row"><span className="dot warn" /><span>{sc.label}</span><span className="action-error" style={{ margin: 0 }}>{r.error ?? "no result"}</span></div>;
          const v = sc.verdict(r.result);
          return (
            <div key={sc.id}>
              <div className="row"><span className={`dot ${v.tone === "neutral" ? "" : v.tone}`} /><span className={`verdict outcome ${v.tone === "neutral" ? "" : v.tone}`}>{v.headline}</span></div>
              <div className="faint small" style={{ paddingLeft: 15 }}>{sc.label} · {v.detail} · {fmtClock(r.at)}</div>
            </div>
          );
        })}
      </div>
    );
  }

  const legit = (side: Side) => {
    const r = sides[side].results["legit-check"];
    if (!r?.result) return <span className="faint">Not checked yet — run “normal user workflow”.</span>;
    const v = SCENARIOS[0]?.verdict(r.result);
    return v ? <span className={`outcome ${v.tone}`}>{v.headline}</span> : null;
  };
  const noImmune = (what: string) => <span className="faint">None. Without Immune there is no {what}.</span>;
  const quarantinedRoutes = cp.quarantines.flatMap((x) => (x.scope.routes ?? []).map((r) => ({ route: r, state: x.state })));

  return (
    <div className="stack lg">
      <div className="panel">
        <div className="panel-head"><h3>Run a scenario against both applications</h3><button type="button" className="btn sm ghost" disabled={running !== null} onClick={() => run("reset")}>{running === "reset" ? "Resetting…" : "Reset both apps"}</button></div>
        <div className="panel-body grid g4">
          {SCENARIOS.map((sc) => (
            <div key={sc.id} className="stack sm">
              <span className="faint small">{sc.demo}</span>
              <button type="button" className={sc.id === "legit-check" ? "btn" : "btn danger"} disabled={running !== null} onClick={() => run(sc.id)} style={{ justifyContent: "center" }}>
                {running === sc.id ? "Running…" : sc.label}
              </button>
              <span className="dim small">{sc.plain}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="split">
        <div className="cell head"><h2>Without Immune</h2><span className="badge">unprotected</span></div>
        <div className="cell head"><h2>With Immune</h2><span className="badge accent">protected</span></div>
        <div className="cell"><div className="question">Application status</div>{appStatus("unprotected", unprotected)}</div>
        <div className="cell"><div className="question">Application status</div>{appStatus("protected", protectedApp)}</div>
        <div className="cell"><div className="question">What happened</div>{results("unprotected")}</div>
        <div className="cell"><div className="question">What happened</div>{results("protected")}</div>
        <div className="cell"><div className="question">Legitimate workflow</div>{legit("unprotected")}</div>
        <div className="cell"><div className="question">Legitimate workflow</div>{legit("protected")}</div>
        <div className="cell"><div className="question">Live security events</div>{noImmune("record of what was attempted")}</div>
        <div className="cell"><div className="row between"><div className="question">Live security events</div><span className="faint small row tight"><span className={`dot ${stream === "open" ? "ok" : stream === "connecting" ? "warn" : "danger"}`} />{stream === "open" ? "streaming" : stream === "connecting" ? "connecting" : "stream unavailable"}</span></div>
            {cp.error ? <span className="action-error">{cp.error}</span> : events.length === 0 ? <span className="faint">No events yet. They appear here the moment the agent enforces a policy or an incident changes.</span> : (
              <div className="feed" aria-live="polite">
                {events.map((e) => { const d = describeEvent(e); return <div key={e.id} className="feed-row"><span className="faint">{fmtClock(e.at)}</span><span className={`outcome ${d.tone === "neutral" ? "" : d.tone}`}>{d.label}</span><span className="dim" style={{ overflowWrap: "anywhere" }}>{d.text}</span></div>; })}
              </div>
            )}</div>
        <div className="cell"><div className="question">Incident timeline</div>{noImmune("incident — nobody is told")}</div>
        <div className="cell"><div className="question">Incident timeline</div>
            {!cp.incident ? <span className="faint">No incident has been raised.</span> : (
              <div className="stack sm">
                <div className="row"><span className="badge mono warn">{cp.incident.state}</span><Link className="link" href={`/incidents/${cp.incident.id}`} style={{ fontWeight: 500 }}>{cp.incident.title} →</Link><span className="faint small">containment: {cp.incident.containmentStatus}</span></div>
                <div className="feed" style={{ maxHeight: 190 }}>
                  {cp.timeline.slice(-12).map((t) => <div key={t.id} className="feed-row"><span className="faint">{fmtClock(t.at)}</span><span className="faint">{t.kind}</span><span style={{ fontFamily: "var(--sans)", fontSize: 12.5 }}>{t.summary}</span></div>)}
                </div>
              </div>
            )}</div>
        <div className="cell"><div className="question">Active policy</div>{noImmune("policy")}</div>
        <div className="cell"><div className="question">Active policy</div>
            {cp.policies.length === 0 ? <span className="faint">No policy is enforcing or in shadow. The protected app currently behaves like the unprotected one.</span> : (
              <div className="stack sm">{cp.policies.slice(0, 5).map((p) => <div key={p.id} className="row"><span className={p.status === "ENFORCING" ? "badge mono ok" : "badge mono accent"}>{p.status}</span><Link className="link" href={`/policies/${p.id}`}>{p.title}</Link><span className="mono faint">{p.action.type}</span></div>)}</div>
            )}</div>
        <div className="cell"><div className="question">Endpoint quarantine</div>{noImmune("way to isolate one endpoint while the rest keeps working")}</div>
        <div className="cell"><div className="question">Endpoint quarantine</div>
            {quarantinedRoutes.length === 0 && cp.quarantines.length === 0 ? <span className="faint">No endpoint is quarantined. Every endpoint is serving.</span> : (
              <div className="stack sm">
                {cp.quarantines.map((x) => <div key={x.id} className="row"><span className={x.state === "QUARANTINED" ? "badge mono ok" : "badge mono warn"}>{x.state}</span><span className="mono">{(x.scope.routes ?? x.scope.operations ?? []).join(", ")}</span><span className="faint small">{Object.values(x.checklist).filter(Boolean).length}/6 restoration conditions met</span></div>)}
                <span className="faint small">Only these routes answer 503. Everything else keeps working.</span>
              </div>
            )}</div>
        <div className="cell"><div className="question">Verification result</div>{noImmune("independent check that a fix works")}</div>
        <div className="cell"><div className="question">Verification result</div>
            {!cp.verification ? <span className="faint">No verification has been run.</span> : (
              <div className="row"><span className="badge mono">{cp.verification.result ?? cp.verification.status}</span><span className="dim small">{cp.verification.kind} · security tests {cp.verification.securityTestsPass === null ? "not run" : cp.verification.securityTestsPass ? "pass" : "fail"} · regression tests {cp.verification.regressionTestsPass === null ? "not run" : cp.verification.regressionTestsPass ? "pass" : "fail"}</span><Link className="link small" href="/appclone">details →</Link></div>
            )}</div>
      </div>
    </div>
  );
}
