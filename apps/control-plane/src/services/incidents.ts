import type { Db, Queryable } from "@immune/db";
import { newId } from "@immune/db";
import { incidentActions, incidentEvidence, incidents } from "@immune/db/schema";
import type { IncidentListFilter, IncidentStore, IncidentStoreError, StoredIncident } from "@immune/incident-engine";
import { err, type Incident, INCIDENT_TRANSITIONS, IncidentSchema, type IncidentState, type IncidentTimelineEntry, ok, type Page, type Result, type Severity } from "@immune/shared-types";
import { and, asc, desc, eq, inArray, notInArray, sql } from "drizzle-orm";
import { type Actor, audit, type Ctx, cursorWhere, illegalTransition, notFound, type R, toPage } from "../core";

const CLOSED: IncidentState[] = ["RESOLVED", "DISMISSED"];
const isOpen = (s: IncidentState) => !CLOSED.includes(s);
const incidentOf = (row: { data: unknown }): Incident => row.data as Incident;

const isUniqueViolation = (e: unknown): boolean => typeof e === "object" && e !== null && "code" in e && e.code === "23505";

/** Postgres implementation of the incident-engine persistence contract. */
export class PgIncidentStore implements IncidentStore {
  constructor(private readonly q: Queryable) {}

  async create(incident: Incident): Promise<Result<StoredIncident, IncidentStoreError>> {
    try {
      await this.q.insert(incidents).values({ id: incident.id, tenantId: incident.tenantId, applicationId: incident.applicationId, state: incident.state, severity: incident.severity, dedupKey: incident.dedupKey, version: 1, data: incident, createdAt: incident.createdAt, updatedAt: incident.updatedAt });
      return ok({ incident, version: 1 });
    } catch (e) {
      if (!isUniqueViolation(e)) throw e;
      const existing = await this.findOpenByDedupKey(incident.tenantId, incident.dedupKey);
      if (!existing) throw e;
      return err({ code: "duplicate-open-dedup-key", existingId: existing.incident.id });
    }
  }

  async get(tenantId: string, id: string): Promise<StoredIncident | null> {
    const [row] = await this.q.select().from(incidents).where(and(eq(incidents.id, id), eq(incidents.tenantId, tenantId))).limit(1);
    return row ? { incident: incidentOf(row), version: row.version } : null;
  }

  async findOpenByDedupKey(tenantId: string, dedupKey: string): Promise<StoredIncident | null> {
    const [row] = await this.q.select().from(incidents).where(and(eq(incidents.tenantId, tenantId), eq(incidents.dedupKey, dedupKey), notInArray(incidents.state, CLOSED))).limit(1);
    return row ? { incident: incidentOf(row), version: row.version } : null;
  }

  async update(tenantId: string, id: string, expectedVersion: number, next: Incident): Promise<Result<StoredIncident, IncidentStoreError>> {
    const data: Incident = { ...next, id, tenantId };
    const rows = await this.q
      .update(incidents)
      .set({ state: data.state, severity: data.severity, dedupKey: data.dedupKey, data, updatedAt: data.updatedAt, version: expectedVersion + 1 })
      .where(and(eq(incidents.id, id), eq(incidents.tenantId, tenantId), eq(incidents.version, expectedVersion)))
      .returning({ version: incidents.version });
    if (rows[0]) return ok({ incident: data, version: rows[0].version });
    const current = await this.get(tenantId, id);
    return current ? err({ code: "version-conflict", currentVersion: current.version }) : err({ code: "not-found" });
  }

  async appendTimeline(tenantId: string, entry: IncidentTimelineEntry): Promise<void> {
    await this.q.insert(incidentEvidence).values({ id: entry.id, tenantId, incidentId: entry.incidentId, at: entry.at, kind: entry.kind, actor: entry.actor, summary: entry.summary, data: entry.data ?? null });
  }

  async listTimeline(tenantId: string, incidentId: string): Promise<IncidentTimelineEntry[]> {
    const rows = await this.q.select().from(incidentEvidence).where(and(eq(incidentEvidence.tenantId, tenantId), eq(incidentEvidence.incidentId, incidentId))).orderBy(asc(incidentEvidence.at), asc(incidentEvidence.id)).limit(2000);
    return rows.map(toEntry);
  }

  async list(tenantId: string, filter: IncidentListFilter = {}): Promise<Page<Incident>> {
    return listIncidents(this.q, tenantId, { applicationIds: filter.applicationId ? [filter.applicationId] : null, states: filter.states, severities: filter.severities, openOnly: filter.openOnly }, { limit: Math.min(Math.max(filter.limit ?? 50, 1), 200), cursor: filter.cursor ?? undefined });
  }
}

export const toEntry = (r: typeof incidentEvidence.$inferSelect): IncidentTimelineEntry => ({ id: r.id, incidentId: r.incidentId, at: r.at, kind: r.kind as IncidentTimelineEntry["kind"], actor: r.actor, summary: r.summary, ...(r.data ? { data: r.data } : {}) });

export async function listIncidents(q: Queryable, tenantId: string, f: { applicationIds: readonly string[] | null; states?: string[]; severities?: string[]; openOnly?: boolean }, page: { limit: number; cursor?: string }): Promise<Page<Incident>> {
  const rows = await q
    .select()
    .from(incidents)
    .where(
      and(
        eq(incidents.tenantId, tenantId),
        f.applicationIds ? inArray(incidents.applicationId, [...f.applicationIds, ""]) : undefined,
        f.states?.length ? inArray(incidents.state, f.states) : undefined,
        f.severities?.length ? inArray(incidents.severity, f.severities) : undefined,
        f.openOnly ? notInArray(incidents.state, CLOSED) : undefined,
        cursorWhere(incidents.createdAt, incidents.id, page),
      ),
    )
    .orderBy(desc(incidents.createdAt), desc(incidents.id))
    .limit(page.limit + 1);
  return toPage(rows, page, (r) => ({ k: r.createdAt, id: r.id }), incidentOf);
}

const actorLabel = (a: Actor) => `${a.type}:${a.id}`;

export async function timeline(ctx: Ctx, q: Queryable, tenantId: string, incidentId: string, kind: IncidentTimelineEntry["kind"], actor: Actor, summary: string, data?: Record<string, unknown>): Promise<IncidentTimelineEntry> {
  const entry: IncidentTimelineEntry = { id: newId("tl"), incidentId, at: ctx.now(), kind, actor: actorLabel(actor), summary, ...(data ? { data } : {}) };
  await new PgIncidentStore(q).appendTimeline(tenantId, entry);
  return entry;
}

export interface NewIncident {
  tenantId: string;
  applicationId: string;
  title: string;
  severity: Severity;
  confidence: number;
  detectionSource: Incident["detectionSource"];
  dedupKey: string;
  potentialImpact: string;
  affectedEndpoints?: { method: string; route: string }[];
  affectedSessions?: string[];
  behavioralDeviations?: string[];
  vulnerabilityId?: string | null;
  deploymentId?: string | null;
  activePolicyIds?: string[];
  uncertainties?: string[];
}

function build(ctx: Ctx, n: NewIncident): Incident {
  const now = ctx.now();
  return IncidentSchema.parse({
    id: newId("inc"),
    tenantId: n.tenantId,
    applicationId: n.applicationId,
    deploymentId: n.deploymentId ?? null,
    title: n.title.slice(0, 200),
    state: "DETECTED",
    severity: n.severity,
    confidence: n.confidence,
    detectionSource: n.detectionSource,
    dedupKey: n.dedupKey,
    vulnerabilityId: n.vulnerabilityId ?? null,
    affectedEndpoints: n.affectedEndpoints ?? [],
    affectedSessions: n.affectedSessions ?? [],
    behavioralDeviations: n.behavioralDeviations ?? [],
    potentialImpact: n.potentialImpact,
    observedImpact: null,
    containmentStatus: "none",
    activePolicyIds: n.activePolicyIds ?? [],
    remediationRecommendations: [],
    verificationRequirements: [],
    uncertainties: n.uncertainties ?? [],
    assignedOwner: null,
    signalCount: 1,
    createdAt: now,
    updatedAt: now,
    resolvedAt: null,
  });
}

const MAX_LISTED = 50;
const mergeEndpoints = (a: { method: string; route: string }[], b: { method: string; route: string }[]) => {
  const seen = new Map(a.map((e) => [`${e.method} ${e.route}`, e]));
  for (const e of b) if (seen.size < MAX_LISTED) seen.set(`${e.method} ${e.route}`, e);
  return [...seen.values()];
};

export interface Signal extends NewIncident {
  count: number;
  summary: string;
  /** Fold into this incident when it is still open (policy already tied to an incident). */
  incidentId?: string;
  /** False when the caller sends its own, more specific notification for a newly opened incident. */
  notify?: boolean;
}

/**
 * Folds a signal into the open incident with the same dedup key, or opens one. The advisory lock makes concurrent
 * telemetry batches agree on a single incident; the partial unique index is the backstop.
 */
export async function raiseOrFold(ctx: Ctx, db: Db, signal: Signal, actor: Actor): Promise<{ incident: Incident; created: boolean }> {
  const result = await db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${`incident:${signal.tenantId}:${signal.dedupKey}`}))`);
    const store = new PgIncidentStore(tx);
    let existing = signal.incidentId ? await store.get(signal.tenantId, signal.incidentId) : null;
    if (existing && !isOpen(existing.incident.state)) existing = null;
    existing ??= await store.findOpenByDedupKey(signal.tenantId, signal.dedupKey);
    if (!existing) {
      const incident = { ...build(ctx, signal), signalCount: signal.count };
      const created = await store.create(incident);
      if (!created.ok) throw new Error(`incident create failed under lock: ${created.error.code}`);
      await timeline(ctx, tx, signal.tenantId, incident.id, "signal", actor, signal.summary, { count: signal.count });
      await audit(ctx, tx, { tenantId: signal.tenantId, actor, action: "incident.create", resourceType: "incident", resourceId: incident.id, applicationId: signal.applicationId, detail: { dedupKey: signal.dedupKey, severity: signal.severity, source: signal.detectionSource } });
      return { incident, created: true };
    }
    const prev = existing.incident;
    const next: Incident = {
      ...prev,
      signalCount: prev.signalCount + signal.count,
      affectedEndpoints: mergeEndpoints(prev.affectedEndpoints, signal.affectedEndpoints ?? []),
      affectedSessions: [...new Set([...prev.affectedSessions, ...(signal.affectedSessions ?? [])])].slice(0, MAX_LISTED),
      behavioralDeviations: [...new Set([...prev.behavioralDeviations, ...(signal.behavioralDeviations ?? [])])].slice(0, MAX_LISTED),
      updatedAt: ctx.now(),
    };
    const updated = await store.update(signal.tenantId, prev.id, existing.version, next);
    if (!updated.ok) throw new Error(`incident update failed under lock: ${updated.error.code}`);
    // The timeline is for humans: one entry per minute of repeated signals, the counter carries the volume.
    const [last] = await tx.select({ at: incidentEvidence.at }).from(incidentEvidence).where(and(eq(incidentEvidence.incidentId, prev.id), eq(incidentEvidence.kind, "signal"))).orderBy(desc(incidentEvidence.at)).limit(1);
    if (!last || ctx.now() - last.at > 60_000) await timeline(ctx, tx, signal.tenantId, prev.id, "signal", actor, signal.summary, { count: signal.count, total: next.signalCount });
    return { incident: next, created: false };
  });
  ctx.events.publish({ type: result.created ? "incident.created" : "incident.updated", tenantId: signal.tenantId, applicationId: signal.applicationId, data: { incident: result.incident } });
  if (result.created && signal.notify !== false) await notifyIncident(ctx, result.incident);
  return result;
}

export async function notifyIncident(ctx: Ctx, incident: Incident): Promise<void> {
  const text = `[${incident.severity.toUpperCase()}] ${incident.title} — ${incident.state}`;
  const blocks = [
    { type: "header", text: { type: "plain_text", text: `Immune incident: ${incident.title}`.slice(0, 150) } },
    { type: "section", fields: [
      { type: "mrkdwn", text: `*Severity*\n${incident.severity}` },
      { type: "mrkdwn", text: `*State*\n${incident.state}` },
      { type: "mrkdwn", text: `*Source*\n${incident.detectionSource}` },
      { type: "mrkdwn", text: `*Containment*\n${incident.containmentStatus}` },
    ] },
    { type: "section", text: { type: "mrkdwn", text: `*Potential impact*\n${incident.potentialImpact}\n*Observed impact*\n${incident.observedImpact ?? "not established"}` } },
    { type: "context", elements: [{ type: "mrkdwn", text: `Incident \`${incident.id}\` · ${ctx.config.publicUrl}/v1/incidents/${incident.id}` }] },
  ];
  try {
    const sent = await ctx.slack.postMessage(incident.tenantId, { text, blocks, incidentId: incident.id });
    await timeline(ctx, ctx.db, incident.tenantId, incident.id, "notification", { type: "system", id: "slack" }, sent.ok ? `Slack notification sent (${sent.value.mode})` : `Slack notification failed (${sent.error.code})`);
  } catch (e) {
    ctx.log.warn({ err: e, incidentId: incident.id }, "incident notification failed");
  }
}

export async function createManual(ctx: Ctx, q: Queryable, n: Omit<NewIncident, "dedupKey" | "detectionSource" | "confidence"> & { confidence?: number }, actor: Actor): Promise<Incident> {
  const incident = build(ctx, { ...n, confidence: n.confidence ?? 0.5, detectionSource: "manual", dedupKey: `manual:${n.applicationId}:${newId("k")}` });
  const created = await new PgIncidentStore(q).create(incident);
  if (!created.ok) throw new Error(`manual incident create failed: ${created.error.code}`);
  await timeline(ctx, q, n.tenantId, incident.id, "note", actor, "Incident opened manually");
  await audit(ctx, q, { tenantId: n.tenantId, actor, action: "incident.create", resourceType: "incident", resourceId: incident.id, applicationId: n.applicationId, detail: { source: "manual", severity: n.severity } });
  ctx.events.publish({ type: "incident.created", tenantId: n.tenantId, applicationId: n.applicationId, data: { incident } });
  return incident;
}

/** Read-modify-write with the store's compare-and-swap; retried because detection may fold signals concurrently. */
export async function mutateIncident(ctx: Ctx, q: Queryable, tenantId: string, id: string, change: (i: Incident) => R<Incident>): Promise<R<Incident>> {
  const store = new PgIncidentStore(q);
  for (let attempt = 0; attempt < 5; attempt++) {
    const current = await store.get(tenantId, id);
    if (!current) return notFound("incident");
    const next = change(current.incident);
    if (!next.ok) return next;
    const saved = await store.update(tenantId, id, current.version, { ...next.value, updatedAt: ctx.now() });
    if (saved.ok) {
      ctx.events.publish({ type: "incident.updated", tenantId, applicationId: saved.value.incident.applicationId, data: { incident: saved.value.incident } });
      return ok(saved.value.incident);
    }
    if (saved.error.code === "not-found") return notFound("incident");
  }
  return { ok: false, error: { status: 409, code: "conflict", message: "incident was modified concurrently; retry" } };
}

export async function transitionIncident(ctx: Ctx, q: Queryable, tenantId: string, id: string, to: IncidentState, actor: Actor, note?: string, requestId?: string | null): Promise<R<Incident>> {
  let from: IncidentState | null = null;
  const result = await mutateIncident(ctx, q, tenantId, id, (i) => {
    const allowed = INCIDENT_TRANSITIONS[i.state];
    if (!allowed.includes(to)) return illegalTransition(i.state, to, allowed);
    from = i.state;
    return ok({ ...i, state: to, resolvedAt: to === "RESOLVED" ? ctx.now() : i.resolvedAt });
  });
  if (!result.ok) return result;
  await timeline(ctx, q, tenantId, id, "state-change", actor, `${from} → ${to}${note ? `: ${note}` : ""}`, { from, to });
  await q.insert(incidentActions).values({ id: newId("act"), tenantId, incidentId: id, at: ctx.now(), action: `transition:${to}`, actor: actorLabel(actor), outcome: "success", data: { from, to } });
  await audit(ctx, q, { tenantId, actor, action: "incident.transition", resourceType: "incident", resourceId: id, applicationId: result.value.applicationId, requestId, detail: { from, to } });
  return result;
}

/** Moves the incident along only where the transition table allows it; containment state never forces an illegal jump. */
export async function reflectContainment(ctx: Ctx, q: Queryable, tenantId: string, id: string, status: Incident["containmentStatus"], target: IncidentState | null, policyId: string | null, actor: Actor): Promise<void> {
  let moved: { from: IncidentState; to: IncidentState } | null = null;
  const result = await mutateIncident(ctx, q, tenantId, id, (i) => {
    const canMove = target !== null && i.state !== target && INCIDENT_TRANSITIONS[i.state].includes(target);
    moved = canMove && target ? { from: i.state, to: target } : null;
    const activePolicyIds = policyId && status !== "restored" ? [...new Set([...i.activePolicyIds, policyId])] : i.activePolicyIds.filter((p) => p !== policyId || status !== "restored");
    return ok({ ...i, containmentStatus: status, activePolicyIds, state: canMove && target ? target : i.state });
  });
  if (result.ok) await timeline(ctx, q, tenantId, id, "action", actor, `Containment status: ${status}`, moved ? { ...(moved as { from: IncidentState; to: IncidentState }) } : undefined);
}
