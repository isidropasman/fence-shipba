"use client";

import { AUTHORITY_ACTIONS, type AuthorityAction, type AuthorityGrant, type AuthorityMode } from "@immune/shared-types";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { callControlPlane } from "@/lib/browser-api";
import { humanize } from "@/lib/format";
import type { AuthorityMatrix } from "@/lib/types";

type Limits = AuthorityGrant["limits"];
type Row = { mode: AuthorityMode; limits: Limits; expiresInDays: string };

const DISRUPTIVE = new Set<AuthorityAction>(["rate-limit-sessions", "request-additional-authentication", "restrict-sensitive-operations", "revoke-sessions", "block-endpoints", "apply-external-waf-policies", "restore-endpoints", "create-pull-requests"]);
const MODES: { value: AuthorityMode; label: string }[] = [
  { value: "never", label: "Never" },
  { value: "ask-first", label: "Ask first" },
  { value: "automatic", label: "Automatic within limits" },
];
const NUMERIC: { key: "maxEndpoints" | "maxSessions" | "maxActionsPerHour" | "maxDurationSeconds"; label: string }[] = [
  { key: "maxEndpoints", label: "Max endpoints" },
  { key: "maxSessions", label: "Max sessions" },
  { key: "maxActionsPerHour", label: "Max actions / hour" },
  { key: "maxDurationSeconds", label: "Max duration (s)" },
];

export function AuthorityMatrixEditor({ initial }: { initial: AuthorityMatrix }) {
  const router = useRouter();
  const [rows, setRows] = useState<Record<string, Row>>(() =>
    Object.fromEntries(AUTHORITY_ACTIONS.map((a) => [a, { mode: initial.matrix[a]?.mode ?? "ask-first", limits: initial.matrix[a]?.limits ?? {}, expiresInDays: "" }])),
  );
  const [dirty, setDirty] = useState<Set<AuthorityAction>>(new Set());
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);

  function update(action: AuthorityAction, patch: Partial<Row>) {
    setRows((prev) => ({ ...prev, [action]: { ...(prev[action] as Row), ...patch } }));
    setDirty((prev) => new Set(prev).add(action));
    setNote(null);
  }

  function missingLimits(action: AuthorityAction): boolean {
    const row = rows[action];
    if (!row || row.mode !== "automatic" || !DISRUPTIVE.has(action)) return false;
    return Object.values(row.limits).every((v) => v === undefined);
  }

  async function save() {
    const unbounded = [...dirty].filter(missingLimits);
    if (unbounded.length > 0) {
      setNote({ ok: false, text: `Set at least one limit for: ${unbounded.join(", ")}. Disruptive actions cannot be automatic without bounds.` });
      return;
    }
    const matrix: Record<string, { mode: AuthorityMode; limits?: Limits; expiresAt?: number | null }> = {};
    for (const action of dirty) {
      const row = rows[action];
      if (!row) continue;
      const days = Number(row.expiresInDays);
      matrix[action] = {
        mode: row.mode,
        limits: row.mode === "automatic" ? row.limits : {},
        expiresAt: row.mode === "automatic" && Number.isFinite(days) && days > 0 ? Date.now() + days * 86_400_000 : null,
      };
    }
    setBusy(true);
    const res = await callControlPlane("/v1/authority", { method: "PUT", body: { applicationId: initial.applicationId, matrix } });
    setBusy(false);
    if (!res.ok) setNote({ ok: false, text: res.error });
    else {
      setNote({ ok: true, text: "Authority matrix saved." });
      setDirty(new Set());
      router.refresh();
    }
  }

  return (
    <div className="stack">
      <div className="table-wrap">
        <table className="t">
          <thead><tr><th>Action</th><th>Authority</th><th>Limits (automatic only)</th><th>Source</th></tr></thead>
          <tbody>
            {AUTHORITY_ACTIONS.map((action) => {
              const row = rows[action];
              const entry = initial.matrix[action];
              if (!row) return null;
              return (
                <tr key={action}>
                  <td>
                    <div className="primary">{humanize(action)}</div>
                    <div className="faint small">{DISRUPTIVE.has(action) ? "can interrupt users or change external systems" : "observational"}</div>
                  </td>
                  <td>
                    <fieldset className="row tight" style={{ border: 0, padding: 0, margin: 0 }} aria-label={`${action} authority`}>
                      {MODES.map((m) => (
                        <button key={m.value} type="button" aria-pressed={row.mode === m.value} className={row.mode === m.value ? "btn sm primary" : "btn sm ghost"} onClick={() => update(action, { mode: m.value })}>
                          {m.label}
                        </button>
                      ))}
                    </fieldset>
                  </td>
                  <td>
                    {row.mode !== "automatic" ? <span className="faint small">{row.mode === "never" ? "Immune will not do this, even if asked." : "A person approves every time."}</span> : (
                      <div className="row tight">
                        <label className="field">Min severity
                          <select className="select narrow" value={row.limits.minSeverity ?? ""} onChange={(e) => update(action, { limits: { ...row.limits, minSeverity: e.target.value === "" ? undefined : (e.target.value as Limits["minSeverity"]) } })}>
                            <option value="">any</option><option value="low">low</option><option value="medium">medium</option><option value="high">high</option><option value="critical">critical</option>
                          </select>
                        </label>
                        <label className="field">Min confidence
                          <input className="input narrow" style={{ width: 74 }} type="number" min={0} max={1} step={0.05} value={row.limits.minConfidence ?? ""} onChange={(e) => update(action, { limits: { ...row.limits, minConfidence: e.target.value === "" ? undefined : Number(e.target.value) } })} />
                        </label>
                        {NUMERIC.map((n) => (
                          <label key={n.key} className="field">{n.label}
                            <input className="input narrow" style={{ width: 92 }} type="number" min={1} step={1} value={row.limits[n.key] ?? ""} onChange={(e) => update(action, { limits: { ...row.limits, [n.key]: e.target.value === "" ? undefined : Math.trunc(Number(e.target.value)) } })} />
                          </label>
                        ))}
                        <label className="field">Expires in (days)
                          <input className="input narrow" style={{ width: 92 }} type="number" min={1} step={1} placeholder="no expiry" value={row.expiresInDays} onChange={(e) => update(action, { expiresInDays: e.target.value })} />
                        </label>
                        {missingLimits(action) ? <span className="action-error">At least one limit is required.</span> : null}
                      </div>
                    )}
                  </td>
                  <td className="small">{dirty.has(action) ? <span style={{ color: "var(--warn)" }}>unsaved</span> : entry?.source === "grant" ? "standing grant" : <span className="faint">default</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="row">
        <button type="button" className="btn primary" disabled={busy || dirty.size === 0} onClick={save}>{busy ? "Saving…" : `Save ${dirty.size || ""} change${dirty.size === 1 ? "" : "s"}`}</button>
        {note ? <span className={note.ok ? "action-ok" : "action-error"}>{note.text}</span> : null}
      </div>
    </div>
  );
}
