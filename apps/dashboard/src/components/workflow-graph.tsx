"use client";

import { useMemo, useState } from "react";
import type { WorkflowEdge, WorkflowModel } from "@/lib/types";

const NODE_W = 178;
const NODE_H = 34;
const COL_GAP = 96;
const ROW_GAP = 18;
const PAD = 28;
// Back-edges arc above their nodes; the extra top margin keeps those arcs inside the viewBox.
const TOP = 64;
const MAX_EDGES = 90;
const RARE = 0.02;

interface Placed {
  id: string;
  x: number;
  y: number;
  layer: number;
  count: number;
  sensitive: boolean;
  critical: boolean;
}

function layout(model: WorkflowModel, edges: WorkflowEdge[], entry: string[]) {
  const meta = new Map(model.nodes.map((n) => [n.id, n]));
  const ids = new Set<string>(entry);
  for (const e of edges) {
    ids.add(e.source);
    ids.add(e.target);
  }
  const out = new Map<string, WorkflowEdge[]>();
  for (const e of edges) {
    const list = out.get(e.source) ?? [];
    list.push(e);
    out.set(e.source, list);
  }
  // Layer = BFS distance from an entry point following the most frequent transitions first; cycles keep the first (shortest) layer.
  const layerOf = new Map<string, number>();
  let frontier = entry.filter((id) => ids.has(id));
  if (frontier.length === 0) {
    const first = [...ids].sort((a, b) => (meta.get(b)?.count ?? 0) - (meta.get(a)?.count ?? 0))[0];
    if (first) frontier = [first];
  }
  for (const id of frontier) layerOf.set(id, 0);
  let depth = 0;
  while (frontier.length > 0) {
    depth += 1;
    const next: string[] = [];
    for (const id of frontier) {
      for (const e of (out.get(id) ?? []).sort((a, b) => b.count - a.count)) {
        if (!layerOf.has(e.target)) {
          layerOf.set(e.target, depth);
          next.push(e.target);
        }
      }
    }
    frontier = next;
  }
  const maxLayer = Math.max(0, ...layerOf.values());
  for (const id of ids) if (!layerOf.has(id)) layerOf.set(id, maxLayer + 1);

  const layers: string[][] = [];
  for (const [id, layer] of layerOf) {
    const row = layers[layer] ?? [];
    row.push(id);
    layers[layer] = row;
  }
  const placed = new Map<string, Placed>();
  const order = new Map<string, number>();
  layers.forEach((row, layer) => {
    if (!row) return;
    // Barycenter of predecessors in earlier layers keeps frequent paths roughly straight.
    const score = (id: string) => {
      const preds = edges.filter((e) => e.target === id && (layerOf.get(e.source) ?? 0) < layer);
      if (preds.length === 0) return Number.MAX_SAFE_INTEGER - (meta.get(id)?.count ?? 0);
      const weight = preds.reduce((a, e) => a + e.count, 0);
      return preds.reduce((a, e) => a + (order.get(e.source) ?? 0) * e.count, 0) / weight;
    };
    row.sort((a, b) => score(a) - score(b) || (meta.get(b)?.count ?? 0) - (meta.get(a)?.count ?? 0));
    row.forEach((id, i) => {
      order.set(id, i);
      const m = meta.get(id);
      placed.set(id, {
        id,
        layer,
        x: PAD + layer * (NODE_W + COL_GAP),
        y: TOP + i * (NODE_H + ROW_GAP),
        count: m?.count ?? 0,
        sensitive: m?.sensitive ?? false,
        critical: m?.critical ?? false,
      });
    });
  });
  const width = PAD * 2 + layers.length * NODE_W + Math.max(0, layers.length - 1) * COL_GAP;
  const height = TOP + PAD + Math.max(1, ...layers.map((r) => r?.length ?? 0)) * (NODE_H + ROW_GAP);
  return { placed, width, height };
}

function edgePath(a: Placed, b: Placed): string {
  const ay = a.y + NODE_H / 2;
  const by = b.y + NODE_H / 2;
  if (a.id === b.id) {
    const x = a.x + NODE_W;
    return `M ${x} ${ay - 6} C ${x + 34} ${ay - 26}, ${x + 34} ${ay + 26}, ${x} ${ay + 6}`;
  }
  if (b.layer > a.layer) {
    const x1 = a.x + NODE_W;
    const x2 = b.x;
    const mid = (x2 - x1) / 2;
    return `M ${x1} ${ay} C ${x1 + mid} ${ay}, ${x2 - mid} ${by}, ${x2} ${by}`;
  }
  // Back or same-layer transition: arc over the top so it is distinguishable from forward flow.
  const x1 = a.x + NODE_W / 2;
  const x2 = b.x + NODE_W / 2;
  const lift = Math.min(a.y, b.y, 22 + Math.abs(a.layer - b.layer) * 12) + Math.abs(a.y - b.y) * 0.5;
  return `M ${x1} ${a.y} C ${x1} ${a.y - lift}, ${x2} ${b.y - lift}, ${x2} ${b.y}`;
}

export function WorkflowGraph({ model }: { model: WorkflowModel }) {
  const [cohort, setCohort] = useState("");
  const [onlyRare, setOnlyRare] = useState(false);
  const variant = model.variants.find((v) => v.cohort === cohort);
  const allEdges = variant ? variant.edges : model.edges;
  const entryPoints = variant ? variant.entryPoints : model.entryPoints;

  const { shown, hidden, graph, maxCount, entry } = useMemo(() => {
    const entry = entryPoints.map((e) => e.id);
    const sorted = [...allEdges].sort((a, b) => b.count - a.count);
    const rare = sorted.filter((e) => e.probability < RARE);
    const frequent = sorted.filter((e) => e.probability >= RARE);
    const pick = onlyRare ? rare.slice(0, MAX_EDGES) : [...frequent.slice(0, MAX_EDGES - Math.min(rare.length, 24)), ...rare.slice(0, 24)];
    return { shown: pick, hidden: allEdges.length - pick.length, graph: layout(model, pick, entry), maxCount: Math.max(1, ...pick.map((e) => e.count)), entry };
  }, [allEdges, entryPoints, onlyRare, model]);

  const nodes = [...graph.placed.values()];
  return (
    <div>
      <div className="row" style={{ marginBottom: 10 }}>
        <label className="row tight small dim">
          Role
          <select className="select narrow" value={cohort} onChange={(e) => setCohort(e.target.value)}>
            <option value="">All roles · {model.sessions} sessions</option>
            {model.variants.map((v) => (
              <option key={v.cohort} value={v.cohort}>{v.cohort} · {v.sessions} sessions</option>
            ))}
          </select>
        </label>
        <label className="row tight small dim">
          <input type="checkbox" checked={onlyRare} onChange={(e) => setOnlyRare(e.target.checked)} /> Only rare transitions
        </label>
        <span className="faint small">{shown.length} of {allEdges.length} transitions shown{hidden > 0 ? ` · ${hidden} lowest-frequency hidden` : ""}</span>
      </div>
      {shown.length === 0 ? (
        <div className="empty compact"><h3>No transitions for this selection</h3><p>This cohort has no multi-step sessions in the analyzed events{onlyRare ? ", or none below the 2% rarity threshold" : ""}.</p></div>
      ) : (
        <div className="graph-wrap">
          <svg width={graph.width} height={graph.height} viewBox={`0 0 ${graph.width} ${graph.height}`} role="img" aria-label="Discovered workflow graph">
            <defs>
              <marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0 0 L8 4 L0 8 z" fill="#a4abb5" /></marker>
              <marker id="arrow-rare" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0 0 L8 4 L0 8 z" fill="#e2a336" /></marker>
            </defs>
            {shown.map((e) => {
              const a = graph.placed.get(e.source);
              const b = graph.placed.get(e.target);
              if (!a || !b) return null;
              const rare = e.probability < RARE;
              return (
                <path
                  key={`${e.source}→${e.target}`}
                  d={edgePath(a, b)}
                  fill="none"
                  stroke={rare ? "#e2a336" : "#a4abb5"}
                  strokeOpacity={rare ? 0.95 : 0.25 + 0.6 * Math.sqrt(e.count / maxCount)}
                  strokeWidth={rare ? 1.25 : 0.75 + 5.25 * Math.sqrt(e.count / maxCount)}
                  strokeDasharray={rare ? "4 3" : undefined}
                  markerEnd={rare ? "url(#arrow-rare)" : "url(#arrow)"}
                >
                  <title>{`${e.source} → ${e.target}\n${e.count} times · ${(e.probability * 100).toFixed(1)}% of transitions out of ${e.source}${rare ? " · rare" : ""}`}</title>
                </path>
              );
            })}
            {nodes.map((n) => (
              <g key={n.id} transform={`translate(${n.x} ${n.y})`}>
                <title>{`${n.id}\n${n.count} events${n.critical ? " · critical operation" : n.sensitive ? " · sensitive operation" : ""}${entry.includes(n.id) ? " · session entry point" : ""}`}</title>
                <rect width={NODE_W} height={NODE_H} rx={5} fill="#15181b" stroke={n.critical ? "#ef5f5f" : n.sensitive ? "#e2a336" : "#2e343b"} strokeWidth={n.critical || n.sensitive ? 1.5 : 1} />
                {entry.includes(n.id) ? <rect width={3} height={NODE_H} rx={1.5} fill="#8f9eff" /> : null}
                <text x={12} y={21} fontSize={11.5} fontFamily="var(--mono)" fill="#e7e9ec">{n.id.length > 19 ? `${n.id.slice(0, 18)}…` : n.id}</text>
                <text x={NODE_W - 10} y={21} fontSize={10.5} fontFamily="var(--mono)" fill="#6b727d" textAnchor="end">{n.count}</text>
              </g>
            ))}
          </svg>
          <div className="graph-legend">
            <span><span className="legend-line" />thickness = how often the transition happens</span>
            <span><span className="legend-line rare" />rare transition (&lt; 2% of exits)</span>
            <span><span style={{ color: "var(--accent)" }}>▍</span> session entry point</span>
            <span><span style={{ color: "var(--warn)" }}>□</span> sensitive · <span style={{ color: "var(--danger)" }}>□</span> critical operation</span>
          </div>
        </div>
      )}
    </div>
  );
}
