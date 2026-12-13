"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { callControlPlane } from "@/lib/browser-api";
import type { IntegrationInfo } from "@/lib/integration-catalog";

export function CreateApplication() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [environment, setEnvironment] = useState("production");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<{ application: { id: string; name: string }; agentKey: string } | null>(null);

  async function create() {
    setBusy(true);
    setError(null);
    const res = await callControlPlane<{ application: { id: string; name: string }; agentKey: string }>("/v1/applications", { method: "POST", body: { name, environment } });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else {
      setCreated(res.value);
      setName("");
      router.refresh();
    }
  }

  return (
    <div className="panel">
      <div className="panel-head"><h3>Add an application</h3></div>
      <div className="panel-body stack">
        <div className="row">
          <input className="input narrow" style={{ width: 240 }} placeholder="Application name" value={name} onChange={(e) => setName(e.target.value)} aria-label="Application name" />
          <input className="input narrow" style={{ width: 160 }} placeholder="Environment" value={environment} onChange={(e) => setEnvironment(e.target.value)} aria-label="Environment" />
          <button type="button" className="btn sm primary" disabled={busy || name.trim().length < 2} onClick={create}>{busy ? "Creating…" : "Create"}</button>
          {error ? <span className="action-error">{error}</span> : null}
        </div>
        {created ? (
          <div className="callout ok">
            <h4>{created.application.name} created — copy the agent key now</h4>
            <p>It is shown once and stored only as a hash.</p>
            <pre className="code wrap">{created.agentKey}</pre>
            <a className="btn sm" href={`/applications/${created.application.id}/onboarding`}>Continue to install →</a>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function AgentKeyButton({ applicationId }: { applicationId: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [key, setKey] = useState<string | null>(null);

  async function create() {
    setBusy(true);
    setError(null);
    const res = await callControlPlane<{ key: string }>(`/v1/applications/${applicationId}/agent-keys`, { method: "POST", body: { label: "dashboard" } });
    setBusy(false);
    if (res.ok) setKey(res.value.key);
    else setError(res.error);
  }

  return (
    <div className="stack sm">
      <div className="row">
        <button type="button" className="btn sm" onClick={create} disabled={busy}>{busy ? "Generating…" : "Generate agent key"}</button>
        <span className="faint small">The snippet contains a placeholder. A real key is shown once and stored only as a hash.</span>
      </div>
      {error ? <span className="action-error">{error}</span> : null}
      {key ? <pre className="code wrap">FENCE_API_KEY={key}</pre> : null}
    </div>
  );
}

export function ConnectIntegration({ info, connected }: { info: Pick<IntegrationInfo, "key" | "name" | "configFields">; connected: boolean }) {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [values, setValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [verified, setVerified] = useState<string | null>(null);

  async function connect() {
    setBusy(true);
    setError(null);
    setVerified(null);
    const config = Object.fromEntries(Object.entries(values).filter(([, v]) => v.trim() !== ""));
    const res = await callControlPlane<{ verified: string | null }>(`/v1/integrations/${info.key}/connect`, { method: "POST", body: { config } });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else {
      setOpen(false);
      setValues({});
      setVerified(res.value.verified);
      router.refresh();
    }
  }

  async function disconnect() {
    if (!window.confirm(`Disconnect ${info.name}? Stored credentials are removed.`)) return;
    setBusy(true);
    const res = await callControlPlane(`/v1/integrations/${info.key}`, { method: "DELETE" });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else router.refresh();
  }

  return (
    <div className="stack sm">
      <div className="row">
        {connected ? <button type="button" className="btn sm danger" onClick={disconnect} disabled={busy}>Disconnect</button> : null}
        <button type="button" className="btn sm" onClick={() => setOpen(!open)}>{open ? "Cancel" : connected ? "Replace credentials" : "Connect"}</button>
        {error ? <span className="action-error">{error}</span> : null}
        {verified ? <span className="faint small">Connected: {verified}</span> : null}
      </div>
      {open ? (
        <div className="stack sm" style={{ maxWidth: 420 }}>
          {info.configFields.map((f) => (
            <label key={f.key} className="field">{f.label}
              <input className="input" type={f.secret ? "password" : "text"} autoComplete="off" placeholder={f.placeholder} value={values[f.key] ?? ""} onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} />
            </label>
          ))}
          <div><button type="button" className="btn sm primary" onClick={connect} disabled={busy}>{busy ? "Connecting…" : `Connect ${info.name}`}</button></div>
          <span className="faint small">Credentials go to the control plane over the server-side proxy and are stored in its database (not encrypted by Fence); they are never sent back to the dashboard.</span>
        </div>
      ) : null}
    </div>
  );
}
