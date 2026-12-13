"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { callControlPlane } from "@/lib/browser-api";

export interface ActionButtonProps {
  label: string;
  path: string;
  method?: "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  variant?: "default" | "primary" | "danger" | "ghost";
  small?: boolean;
  confirm?: string;
  disabledReason?: string;
  doneNote?: string;
}

export function ActionButton(props: ActionButtonProps) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  async function run() {
    if (props.confirm && !window.confirm(props.confirm)) return;
    setBusy(true);
    setNote(null);
    const res = await callControlPlane<{ status?: string }>(props.path, { method: props.method ?? "POST", body: props.body ?? {} });
    setBusy(false);
    if (!res.ok) {
      setNote({ tone: "error", text: res.error });
      return;
    }
    const pending = res.value?.status === "pending-approval";
    setNote({ tone: "ok", text: pending ? "Approval requested — nothing was changed yet. See the approval queue." : (props.doneNote ?? "Done.") });
    router.refresh();
  }

  const cls = ["btn", props.variant && props.variant !== "default" ? props.variant : "", props.small ? "sm" : ""].filter(Boolean).join(" ");
  return (
    <span style={{ display: "inline-grid" }}>
      <button type="button" className={cls} onClick={run} disabled={busy || props.disabledReason !== undefined} title={props.disabledReason}>
        {busy ? "Working…" : props.label}
      </button>
      {note ? <output className={note.tone === "ok" ? "action-ok" : "action-error"}>{note.text}</output> : null}
    </span>
  );
}
