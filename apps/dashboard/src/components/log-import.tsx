"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { callControlPlane } from "@/lib/browser-api";
import type { QualityReport } from "@/lib/types";
import { QualityView } from "./quality";

interface ImportResponse {
  importId: string;
  accepted: number;
  rejected: number;
  quality: QualityReport;
}

const FORMAT_BY_EXT: Record<string, string> = { json: "json", ndjson: "ndjson", jsonl: "ndjson", csv: "csv" };

export function LogImport({ applicationId }: { applicationId: string }) {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState("ndjson");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ImportResponse | null>(null);

  async function upload() {
    if (!file) return;
    setBusy(true);
    setError(null);
    setResult(null);
    const form = new FormData();
    form.set("applicationId", applicationId);
    form.set("format", format);
    form.set("file", file);
    const res = await callControlPlane<ImportResponse>("/v1/behavior/import", { method: "POST", form });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else {
      setResult(res.value);
      router.refresh();
    }
  }

  return (
    <div className="panel">
      <div className="panel-head">
        <h3>Import historical logs</h3>
        <span className="faint small">JSON, NDJSON, CSV or OTLP traces. Identities are pseudonymized on ingestion.</span>
      </div>
      <div className="panel-body stack">
        <div className="row">
          <input
            type="file"
            accept=".json,.ndjson,.jsonl,.csv"
            aria-label="Log file"
            onChange={(e) => {
              const f = e.target.files?.[0] ?? null;
              setFile(f);
              const ext = f?.name.split(".").pop()?.toLowerCase() ?? "";
              const guessed = FORMAT_BY_EXT[ext];
              if (guessed) setFormat(guessed);
            }}
          />
          <select className="select narrow" value={format} onChange={(e) => setFormat(e.target.value)} aria-label="Format">
            <option value="ndjson">NDJSON</option>
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
            <option value="otlp">OTLP (JSON)</option>
          </select>
          <button type="button" className="btn sm primary" disabled={!file || busy} onClick={upload}>{busy ? "Analyzing…" : "Upload and analyze"}</button>
        </div>
        {error ? <span className="action-error">{error}</span> : null}
        {result ? (
          <div className="stack">
            <div className="callout ok"><h4>Import {result.importId} analyzed</h4><p>{result.accepted} events accepted, {result.rejected} rejected. The workflow graph and data quality below now include this import; build a candidate baseline to learn from it.</p></div>
            <QualityView report={result.quality} />
          </div>
        ) : null}
      </div>
    </div>
  );
}
