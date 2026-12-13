"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { callControlPlane } from "@/lib/browser-api";

// ponytail: mirrors DATADOG_SITES in @fence/log-sources/datadog-site; the control plane rejects anything else anyway.
const SITES = ["datadoghq.com", "datadoghq.eu", "us3.datadoghq.com", "us5.datadoghq.com", "ap1.datadoghq.com"] as const;

export function DatadogConnect({ applicationId, applicationName, sources }: { applicationId: string; applicationName: string; sources: { id: string; label: string }[] }) {
  const router = useRouter();
  const [open, setOpen] = useState(sources.length === 0);
  const [form, setForm] = useState({ site: "datadoghq.com", apiKey: "", applicationKey: "", query: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function connect() {
    setBusy(true);
    setError(null);
    setNotice(null);
    const res = await callControlPlane<{ probe: { status: "ok" | "unverified"; detail: string | null } }>("/v1/integrations/datadog/log-sources", {
      method: "POST",
      body: { applicationId, site: form.site, apiKey: form.apiKey.trim(), applicationKey: form.applicationKey.trim(), query: form.query.trim() },
    });
    setBusy(false);
    if (!res.ok) return setError(res.error);
    setNotice(res.value.probe.status === "ok" ? "Connected: Datadog accepted the keys and the query." : `Saved, but Datadog could not be reached to verify it (${res.value.probe.detail ?? "no detail"}).`);
    setForm({ ...form, apiKey: "", applicationKey: "" });
    setOpen(false);
    router.refresh();
  }

  async function remove(id: string, label: string) {
    if (!window.confirm(`Remove ${label}? Its keys are erased and it is no longer pulled.`)) return;
    setBusy(true);
    const res = await callControlPlane(`/v1/integrations/datadog/log-sources/${id}`, { method: "DELETE" });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else router.refresh();
  }

  const field = (key: keyof typeof form, label: string, secret: boolean, placeholder?: string) => (
    <label className="field">{label}
      <input className="input" type={secret ? "password" : "text"} autoComplete="off" placeholder={placeholder} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
    </label>
  );

  return (
    <div className="stack sm">
      <div className="row">
        {sources.map((s) => <button key={s.id} type="button" className="btn sm danger" onClick={() => remove(s.id, s.label)} disabled={busy}>Remove {s.label}</button>)}
        <button type="button" className="btn sm" onClick={() => setOpen(!open)}>{open ? "Cancel" : sources.length > 0 ? "Add another search" : "Connect"}</button>
        {error ? <span className="action-error">{error}</span> : null}
        {notice ? <span className="faint small">{notice}</span> : null}
      </div>
      {open ? (
        <div className="stack sm" style={{ maxWidth: 420 }}>
          <label className="field">Site
            <select className="select" value={form.site} onChange={(e) => setForm({ ...form, site: e.target.value })}>
              {SITES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          {field("apiKey", "API key", true)}
          {field("applicationKey", "Application key (scope: logs_read_data)", true)}
          {field("query", "Log search query", false, "service:web env:production")}
          <div><button type="button" className="btn sm primary" onClick={connect} disabled={busy || !form.apiKey || !form.applicationKey || !form.query}>{busy ? "Checking with Datadog…" : `Connect Datadog to ${applicationName}`}</button></div>
          <span className="faint small">Fence runs the search once before saving. Keys are stored in the control plane database (not encrypted by Fence) and never shown again.</span>
        </div>
      ) : null}
    </div>
  );
}
