import { alarmFirings, applications, approvals, auditEvents, authorityUses, behavioralEvents, enforcementRecords, idempotencyKeys, incidents, slackOutbox, verificationJobs } from "@fence/db/schema";
import type { Incident, VerificationJob } from "@fence/shared-types";
import { and, eq, inArray, isNull, lt, sql } from "drizzle-orm";
import { audit, type Ctx, SYSTEM } from "../core";
import { PgIncidentStore, timeline } from "./incidents";

const BATCH = 5000;

/**
 * Lifecycle management for the append-heavy tables. Deletes in bounded batches so a backlog never holds a long lock;
 * safe to run concurrently and to re-run (it only removes rows whose retention has passed).
 */
export async function runRetention(ctx: Ctx): Promise<Record<string, number>> {
  const now = ctx.now();
  const deleted: Record<string, number> = {};
  const sweep = async (name: string, table: string, condition: ReturnType<typeof sql>, key = "id") => {
    let total = 0;
    for (let i = 0; i < 200; i++) {
      const rows = await ctx.db.execute(sql`delete from ${sql.identifier(table)} where ${sql.identifier(key)} in (select ${sql.identifier(key)} from ${sql.identifier(table)} where ${condition} limit ${BATCH}) returning 1`);
      total += rows.length;
      if (rows.length < BATCH) break;
    }
    deleted[name] = total;
  };
  await sweep("behavioral_events", "behavioral_events", sql`${behavioralEvents.expiresAt} < ${now}`);
  await sweep("enforcement_records", "enforcement_records", sql`${enforcementRecords.expiresAt} < ${now}`);
  await sweep("audit_events", "audit_events", sql`${auditEvents.expiresAt} < ${now}`);
  await sweep("authority_uses", "authority_uses", sql`${authorityUses.at} < ${now - 7 * 86_400_000}`);
  await sweep("alarm_firings", "alarm_firings", sql`${alarmFirings.createdAt} < ${now - ctx.config.eventsRetentionDays * 86_400_000}`);
  await sweep("slack_outbox", "slack_outbox", sql`${slackOutbox.at} < ${now - ctx.config.eventsRetentionDays * 86_400_000}`);
  const idem = await ctx.db.delete(idempotencyKeys).where(lt(idempotencyKeys.expiresAt, now)).returning({ key: idempotencyKeys.key });
  deleted.idempotency_keys = idem.length;
  // Old bundles and their receipts: keep 90 days and always the current revision of each application.
  const cutoff = now - 90 * 86_400_000;
  const bundles = await ctx.db.execute(sql`delete from policy_bundles b using applications a where a.id = b.application_id and b.issued_at < ${cutoff} and b.revision < a.bundle_revision returning 1`);
  deleted.policy_bundles = bundles.length;
  const receipts = await ctx.db.execute(sql`delete from policy_deployment_receipts r using applications a where a.id = r.application_id and r.at < ${cutoff} and r.revision < a.bundle_revision returning 1`);
  deleted.policy_deployment_receipts = receipts.length;
  const expired = await ctx.db.update(approvals).set({ status: "expired" }).where(and(eq(approvals.status, "pending"), lt(approvals.expiresAt, now))).returning({ id: approvals.id });
  deleted.approvals_expired = expired.length;
  return deleted;
}

/** Jobs nobody picked up or finished must not look "in progress" forever. */
export async function timeOutVerifications(ctx: Ctx, maxAgeMs = 30 * 60_000): Promise<number> {
  const now = ctx.now();
  const stuck = await ctx.db.select().from(verificationJobs).where(and(inArray(verificationJobs.status, ["queued", "running"]), lt(verificationJobs.updatedAt, now - maxAgeMs))).limit(500);
  for (const row of stuck) {
    const job = row.data as VerificationJob;
    const next: VerificationJob = { ...job, status: "timed-out", result: "inconclusive", finishedAt: now, limitations: [...job.limitations, "No verification runner reported a result before the timeout."] };
    await ctx.db.update(verificationJobs).set({ status: "timed-out", data: next, updatedAt: now }).where(and(eq(verificationJobs.id, row.id), eq(verificationJobs.status, row.status)));
    await audit(ctx, ctx.db, { tenantId: row.tenantId, actor: SYSTEM, action: "verification.timeout", resourceType: "verification", resourceId: row.id, applicationId: row.applicationId, outcome: "failed" });
  }
  return stuck.length;
}

/** High/critical incidents still DETECTED after the grace period get one reminder; the timeline entry makes it once-only. */
export async function escalateStaleIncidents(ctx: Ctx, graceMs = 15 * 60_000): Promise<number> {
  const now = ctx.now();
  const rows = await ctx.db.select().from(incidents).where(and(eq(incidents.state, "DETECTED"), inArray(incidents.severity, ["high", "critical"]), lt(incidents.createdAt, now - graceMs))).limit(200);
  let escalated = 0;
  for (const row of rows) {
    const incident = row.data as Incident;
    const entries = await new PgIncidentStore(ctx.db).listTimeline(row.tenantId, row.id);
    if (entries.some((e) => e.data?.escalation === true)) continue;
    await timeline(ctx, ctx.db, row.tenantId, row.id, "notification", SYSTEM, "Escalation: incident not acknowledged within the grace period", { escalation: true });
    await ctx.slack.postMessage(row.tenantId, { text: `Unacknowledged ${incident.severity} incident: ${incident.title}`, blocks: [{ type: "section", text: { type: "mrkdwn", text: `*Unacknowledged ${incident.severity} incident*\n${incident.title}\nOpen for ${Math.round((now - incident.createdAt) / 60_000)} min without triage.` } }], incidentId: row.id });
    escalated++;
  }
  return escalated;
}

export async function listApplications(ctx: Ctx): Promise<{ id: string; tenantId: string }[]> {
  return ctx.db.select({ id: applications.id, tenantId: applications.tenantId }).from(applications).where(isNull(applications.deletedAt));
}

