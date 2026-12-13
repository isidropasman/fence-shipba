import { createHash } from "node:crypto";
import { reviewAlarm, Workflow } from "@fence/ai";
import { evaluateAlarms } from "@fence/alarms";
import { type ActivePolicy, type Candidate, candidatesFor } from "@fence/alarms/candidates";
import { redactEntry } from "@fence/alarms/redact";
import { ALARM_NAMES, type AlarmEntry, AlarmEntrySchema, type AlarmId, type BaselineWindow, DEFAULT_ALARM_CONFIG, type FunnelMark, type InactiveAlarm, type Trigger } from "@fence/alarms/types";
import { newId } from "@fence/db";
import { alarmFirings } from "@fence/db/schema";
import type { NormalizedLogEntry } from "@fence/log-drain/vercel";
import { validatePolicyStatic } from "@fence/policy-engine";
import { type Policy, type PolicyProposal, PolicyProposalSchema } from "@fence/policy-schema";
import { canonicalJson } from "@fence/security";
import { ok } from "@fence/shared-types";
import type { FunnelDecision } from "@fence/traffic-funnel";
import { and, asc, desc, eq, gt, inArray, lt, sql } from "drizzle-orm";
import { z } from "zod";
import { type Actor, appScope, audit, type Ctx, cursorWhere, fail, getApp, lockApp, notFound, type R, toPage, txResult, type UserPrincipal } from "../core";
import { activePolicies } from "./bundles";
import { afterPolicyChange } from "./external-enforcement";
import { raiseOrFold } from "./incidents";
import { activatePolicy, createDraft, loadPolicy, submitPolicy, validatePolicy } from "./policies";

export type AlarmRow = typeof alarmFirings.$inferSelect;
export type AgentStatus = "pending" | "running" | "proposed" | "no-action" | "ai-unavailable" | "budget-exceeded" | "failed";
export const AGENT_STATUSES: readonly AgentStatus[] = ["pending", "running", "proposed", "no-action", "ai-unavailable", "budget-exceeded", "failed"];

const MAX_AGENT_ATTEMPTS = 3;
const STUCK_AFTER_MS = 10 * 60_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const bufferKey = (tenantId: string, applicationId: string): string => `fence:alarm-buffer:${tenantId}:${applicationId}`;

export const markOf = (d: FunnelDecision): FunnelMark => ({ stage: d.stage, verdict: d.verdict, reason: d.reason, ...(d.ruleId ? { ruleId: d.ruleId } : {}) });

export function toAlarmEntry(e: NormalizedLogEntry, mark: FunnelMark | undefined): AlarmEntry {
  const out: AlarmEntry = { timestamp: e.timestamp, ip: e.ip, method: e.method, path: e.path, status: e.status };
  if (e.query !== undefined) out.query = e.query;
  if (e.userAgent !== undefined) out.userAgent = e.userAgent;
  if (e.country !== undefined) out.country = e.country;
  if (e.asn !== undefined) out.asn = e.asn;
  if (e.wafAction !== undefined) out.wafAction = e.wafAction;
  if (e.wafRuleId !== undefined) out.wafRuleId = e.wafRuleId;
  if (mark) out.funnel = mark;
  return out;
}

/**
 * Appends the batch to the application's raw buffer and returns what was there before, in one MULTI. Raw entries
 * (addresses, query strings) live only here: capped, tenant-scoped key, expiring `bufferTtlMs` after the last batch.
 * Entries older than the TTL by event time are dropped on read, so a busy key never serves stale evidence.
 */
async function exchangeBuffer(ctx: Ctx, tenantId: string, applicationId: string, fresh: readonly AlarmEntry[]): Promise<{ history: AlarmEntry[]; buffered: boolean }> {
  const redis = ctx.redis;
  if (!redis || fresh.length === 0) return { history: [], buffered: false };
  const { bufferTtlMs, bufferMaxEntries } = ctx.config.alarms;
  const key = bufferKey(tenantId, applicationId);
  let raw: unknown;
  try {
    const results = await redis
      .multi()
      .lrange(key, 0, -1)
      .rpush(key, ...fresh.map((e) => JSON.stringify(e)))
      .ltrim(key, -bufferMaxEntries, -1)
      .pexpire(key, bufferTtlMs)
      .exec();
    const first = results?.[0];
    if (!first || first[0]) throw first?.[0] ?? new Error("empty MULTI result");
    raw = first[1];
  } catch (e) {
    ctx.log.warn({ err: e, tenantId, applicationId }, "alarm buffer unavailable; alarms see this batch only");
    return { history: [], buffered: false };
  }
  const newest = fresh.reduce((m, e) => Math.max(m, e.timestamp), 0);
  const history: AlarmEntry[] = [];
  for (const line of Array.isArray(raw) ? raw : []) {
    if (typeof line !== "string") continue;
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      continue;
    }
    const parsed = AlarmEntrySchema.safeParse(value);
    if (parsed.success && parsed.data.timestamp >= newest - bufferTtlMs) history.push(parsed.data);
  }
  return { history, buffered: true };
}

export interface AlarmBatchSummary {
  fired: { firingId: string; alarm: AlarmId; key: string }[];
  /** Triggers folded into a firing inside the cooldown. */
  suppressed: number;
  /** Triggers past `maxFiringsPerBatch`, neither recorded nor counted as suppressed. */
  dropped: number;
  inactive: InactiveAlarm[];
  /** False when Redis is unavailable: the triggers then saw only this batch. */
  buffered: boolean;
}

export interface AlarmBatchInput {
  provider: string;
  entries: readonly NormalizedLogEntry[];
  marks: readonly (FunnelMark | undefined)[];
  baseline: readonly BaselineWindow[];
  capabilities: Parameters<typeof evaluateAlarms>[0]["capabilities"];
}

/**
 * Runs after a drain batch is committed: buffers it, evaluates the deterministic triggers, records firings. Never
 * calls a model; the agent runs later from the worker (`runAlarmAgents`).
 */
export async function evaluateDrainAlarms(ctx: Ctx, drain: { id: string; tenantId: string; applicationId: string }, input: AlarmBatchInput): Promise<AlarmBatchSummary> {
  const fresh = input.entries.map((e, i) => toAlarmEntry(e, input.marks[i]));
  const { history, buffered } = await exchangeBuffer(ctx, drain.tenantId, drain.applicationId, fresh);
  const { triggers, inactive } = evaluateAlarms({ history, fresh, baseline: input.baseline, capabilities: input.capabilities }, DEFAULT_ALARM_CONFIG);
  const summary: AlarmBatchSummary = { fired: [], suppressed: 0, dropped: 0, inactive, buffered };
  const ordered = [...triggers].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.at - b.at);
  const kept = ordered.slice(0, ctx.config.alarms.maxFiringsPerBatch);
  summary.dropped = ordered.length - kept.length;
  if (kept.length === 0) return summary;
  const active = (await activePolicies(ctx.db, drain.tenantId, drain.applicationId)).map((p): ActivePolicy => ({ id: p.id, revision: p.revision, category: p.category, title: p.title, scope: p.scope, conditions: p.conditions, onMissingContext: p.onMissingContext, action: p.action, mode: p.mode, priority: p.priority, status: p.status }));
  for (const trigger of kept) {
    const recorded = await recordTrigger(ctx, drain, trigger, active);
    if (recorded.suppressed) summary.suppressed += 1;
    else summary.fired.push({ firingId: recorded.firingId, alarm: trigger.alarm, key: trigger.key });
  }
  return summary;
}

const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 } as const;

async function recordTrigger(ctx: Ctx, drain: { id: string; tenantId: string; applicationId: string }, trigger: Trigger, active: readonly ActivePolicy[]): Promise<{ firingId: string; suppressed: boolean }> {
  const now = ctx.now();
  const actor: Actor = { type: "system", id: `alarm:${trigger.alarm}` };
  const result = await ctx.db.transaction(async (tx) => {
    // Serializes concurrent batches of one application on the same (alarm, key): exactly one of them fires.
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${`alarm:${drain.tenantId}:${drain.applicationId}:${trigger.alarm}:${trigger.key}`}))`);
    const [recent] = await tx
      .select({ id: alarmFirings.id })
      .from(alarmFirings)
      .where(and(eq(alarmFirings.tenantId, drain.tenantId), eq(alarmFirings.applicationId, drain.applicationId), eq(alarmFirings.alarm, trigger.alarm), eq(alarmFirings.key, trigger.key), gt(alarmFirings.createdAt, now - ctx.config.alarms.cooldownMs)))
      .orderBy(desc(alarmFirings.createdAt))
      .limit(1);
    if (recent) {
      await tx.update(alarmFirings).set({ suppressed: sql`${alarmFirings.suppressed} + 1`, lastSuppressedAt: now, updatedAt: now }).where(and(eq(alarmFirings.id, recent.id), eq(alarmFirings.tenantId, drain.tenantId)));
      return { firingId: recent.id, suppressed: true };
    }
    const id = newId("alm");
    const candidates = candidatesFor(trigger, `alarm:${id}`, active);
    await tx.insert(alarmFirings).values({
      id,
      tenantId: drain.tenantId,
      applicationId: drain.applicationId,
      drainId: drain.id,
      alarm: trigger.alarm,
      key: trigger.key,
      keyKind: trigger.keyKind,
      severity: trigger.severity,
      triggerAt: trigger.at,
      reason: trigger.reason.slice(0, 2000),
      goal: trigger.goal,
      metrics: trigger.metrics,
      windowFrom: trigger.window.from,
      windowTo: trigger.window.to,
      windowTruncated: trigger.window.truncated,
      window: trigger.window.entries.map((e) => redactEntry(e, DEFAULT_ALARM_CONFIG)),
      candidates,
      agentStatus: "pending",
      createdAt: now,
      updatedAt: now,
    });
    await audit(ctx, tx, { tenantId: drain.tenantId, actor, action: "alarm.fire", resourceType: "alarm", resourceId: id, applicationId: drain.applicationId, detail: { alarm: trigger.alarm, key: trigger.key, severity: trigger.severity, candidates: candidates.length } });
    return { firingId: id, suppressed: false };
  });
  if (result.suppressed) return result;
  let incidentId: string | null = null;
  if (trigger.openIncident) incidentId = await openIncident(ctx, drain, trigger, result.firingId, actor);
  ctx.events.publish({ type: "alarm.fired", tenantId: drain.tenantId, applicationId: drain.applicationId, data: { firingId: result.firingId, alarm: trigger.alarm, name: ALARM_NAMES[trigger.alarm], key: trigger.key, severity: trigger.severity, reason: trigger.reason, triggerAt: trigger.at, incidentId } });
  return result;
}

async function openIncident(ctx: Ctx, drain: { tenantId: string; applicationId: string }, trigger: Trigger, firingId: string, actor: Actor): Promise<string> {
  const route = trigger.key.slice(trigger.key.indexOf(" ") + 1);
  const methods = [...new Set(trigger.window.entries.filter((e) => e.funnel?.reason === "static-signature").map((e) => e.method))];
  const { incident } = await raiseOrFold(
    ctx,
    ctx.db,
    {
      tenantId: drain.tenantId,
      applicationId: drain.applicationId,
      title: `Attack payload reached ${route}`,
      severity: "high",
      confidence: 0.6,
      detectionSource: "runtime-policy",
      dedupKey: `alarm:A2:${drain.applicationId}:${trigger.key}`,
      potentialImpact: `A request matching stage-1 signature ${String(trigger.metrics.ruleId ?? "")} was answered ${trigger.window.entries.at(-1)?.status ?? "2xx/5xx"} instead of being refused: the payload reached the application.`,
      affectedEndpoints: (methods.length ? methods : ["GET"]).map((method) => ({ method, route })),
      uncertainties: ["A 2xx or 5xx answer shows the payload reached the application, not that it was exploited.", "The signature match comes from the access log only; request bodies are not seen."],
      count: 1,
      summary: `Alarm ${firingId}: ${trigger.reason}`.slice(0, 500),
    },
    actor,
  );
  await ctx.db.update(alarmFirings).set({ incidentId: incident.id, updatedAt: ctx.now() }).where(and(eq(alarmFirings.id, firingId), eq(alarmFirings.tenantId, drain.tenantId)));
  return incident.id;
}

/* ───────────── Agent (worker only, never on the request path) ───────────── */

const StoredCandidate = z.object({ proposal: PolicyProposalSchema, supersedes: z.string().optional(), basis: z.string() });

function storedCandidates(row: AlarmRow): Candidate[] {
  const out: Candidate[] = [];
  for (const c of row.candidates) {
    const parsed = StoredCandidate.safeParse(c);
    if (parsed.success) out.push(parsed.data);
  }
  return out;
}

const proposalHash = (p: PolicyProposal): string => {
  const { suggestedMode: _mode, ...rest } = p;
  return createHash("sha256").update(canonicalJson(rest)).digest("hex");
};

async function finish(ctx: Ctx, row: AlarmRow, status: AgentStatus, patch: Partial<typeof alarmFirings.$inferInsert> = {}): Promise<void> {
  await ctx.db.update(alarmFirings).set({ ...patch, agentStatus: status, updatedAt: ctx.now() }).where(and(eq(alarmFirings.id, row.id), eq(alarmFirings.tenantId, row.tenantId)));
  ctx.events.publish({ type: "alarm.agent", tenantId: row.tenantId, applicationId: row.applicationId, data: { firingId: row.id, alarm: row.alarm, status, policyId: patch.policyId ?? null } });
}

/** Reserves one model call against the tenant's budget, or says no. The reservation is the row itself. */
async function reserveBudget(ctx: Ctx, row: AlarmRow): Promise<boolean> {
  const cfg = ctx.config.alarms;
  const now = ctx.now();
  return ctx.db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${`alarm-budget:${row.tenantId}`}))`);
    const [usage] = await tx
      .select({
        calls: sql<number>`count(*) filter (where ${alarmFirings.agentStartedAt} > ${now - HOUR})::int`,
        tokens: sql<number>`coalesce(sum(${alarmFirings.agentTokens}), 0)::int`,
      })
      .from(alarmFirings)
      .where(and(eq(alarmFirings.tenantId, row.tenantId), eq(alarmFirings.agentCalledModel, true), gt(alarmFirings.agentStartedAt, now - DAY)));
    const calls = usage?.calls ?? 0;
    const tokens = usage?.tokens ?? 0;
    if (calls >= cfg.llmCallsPerTenantPerHour || tokens + cfg.llmTokensPerCall > cfg.llmTokensPerTenantPerDay) return false;
    // Reserved at the call ceiling; corrected to the actual usage when the call returns.
    await tx.update(alarmFirings).set({ agentCalledModel: true, agentTokens: cfg.llmTokensPerCall, agentStartedAt: now }).where(and(eq(alarmFirings.id, row.id), eq(alarmFirings.tenantId, row.tenantId)));
    return true;
  });
}

async function claim(ctx: Ctx, limit: number): Promise<AlarmRow[]> {
  const now = ctx.now();
  return ctx.db.transaction(async (tx) => {
    const rows = await tx.select().from(alarmFirings).where(eq(alarmFirings.agentStatus, "pending")).orderBy(asc(alarmFirings.createdAt)).limit(limit).for("update", { skipLocked: true });
    if (rows.length === 0) return [];
    await tx
      .update(alarmFirings)
      .set({ agentStatus: "running", agentAttempts: sql`${alarmFirings.agentAttempts} + 1`, agentStartedAt: now, updatedAt: now })
      .where(inArray(alarmFirings.id, rows.map((r) => r.id)));
    return rows.map((r) => ({ ...r, agentStatus: "running", agentAttempts: r.agentAttempts + 1, agentStartedAt: now }));
  });
}

/** A worker that died mid-call leaves rows "running": they go back to the queue, or fail after the last attempt. */
async function requeueStuck(ctx: Ctx): Promise<number> {
  const now = ctx.now();
  const stuck = and(eq(alarmFirings.agentStatus, "running"), lt(alarmFirings.agentStartedAt, now - STUCK_AFTER_MS));
  const failed = await ctx.db.update(alarmFirings).set({ agentStatus: "failed", agent: { error: "agent did not finish" }, updatedAt: now }).where(and(stuck, sql`${alarmFirings.agentAttempts} >= ${MAX_AGENT_ATTEMPTS}`)).returning({ id: alarmFirings.id });
  const requeued = await ctx.db.update(alarmFirings).set({ agentStatus: "pending", updatedAt: now }).where(and(stuck, sql`${alarmFirings.agentAttempts} < ${MAX_AGENT_ATTEMPTS}`)).returning({ id: alarmFirings.id });
  return failed.length + requeued.length;
}

export async function runAlarmAgents(ctx: Ctx): Promise<Record<AgentStatus | "requeued", number>> {
  const totals: Record<AgentStatus | "requeued", number> = { pending: 0, running: 0, proposed: 0, "no-action": 0, "ai-unavailable": 0, "budget-exceeded": 0, failed: 0, requeued: await requeueStuck(ctx) };
  for (const row of await claim(ctx, ctx.config.alarms.agentBatch)) {
    let status: AgentStatus;
    try {
      status = await runAgent(ctx, row);
    } catch (e) {
      ctx.log.error({ err: e, firingId: row.id }, "alarm agent failed");
      status = "failed";
      await finish(ctx, row, status, { agent: { error: e instanceof Error ? e.message.slice(0, 300) : "unknown error" } });
    }
    totals[status] += 1;
  }
  return totals;
}

async function runAgent(ctx: Ctx, row: AlarmRow): Promise<AgentStatus> {
  const llm = ctx.llm;
  if (!llm) {
    await finish(ctx, row, "ai-unavailable", { agent: { reason: "No model is configured (ANTHROPIC_API_KEY unset). The alarm stands; no proposal was made." } });
    return "ai-unavailable";
  }
  if (!(await reserveBudget(ctx, row))) {
    await finish(ctx, row, "budget-exceeded", { agent: { reason: "The tenant's alarm-agent model budget is spent for now. The alarm stands; no proposal was made." } });
    return "budget-exceeded";
  }
  const candidates = storedCandidates(row);
  const workflow = new Workflow(`alarm:${row.tenantId}:${row.applicationId}`, llm, { tokens: ctx.config.alarms.llmTokensPerCall, usd: 0, inputUsdPerMillion: 0, outputUsdPerMillion: 0 });
  const data = {
    alarm: row.alarm,
    name: ALARM_NAMES[row.alarm as AlarmId] ?? row.alarm,
    goal: row.goal,
    trigger: { key: row.key, keyKind: row.keyKind, reason: row.reason, metrics: row.metrics, at: row.triggerAt },
    // Already redacted when the firing was recorded: actor as network, query values only where they are the payload.
    window: { from: row.windowFrom, to: row.windowTo, truncated: row.windowTruncated, entries: row.window },
    candidates: candidates.map((c, index) => ({ index, basis: c.basis, supersedes: c.supersedes ?? null })),
  };
  const rec = await reviewAlarm(data, candidates.map((c) => c.proposal), workflow);
  const tokens = Math.min(2_147_483_647, Math.round(workflow.usage.tokens));
  const answered = rec.provenance.startsWith(`${llm.name}#`);
  const agent: Record<string, unknown> = { summary: rec.summary, evidence: rec.evidence, confidence: rec.confidence, limitations: rec.limitations, requiredVerification: rec.requiredVerification, provenance: rec.provenance, candidates: candidates.length, chosen: null };
  if (!answered) {
    await finish(ctx, row, "failed", { agent, agentTokens: tokens });
    return "failed";
  }
  if (!rec.proposal) {
    await finish(ctx, row, "no-action", { agent, agentTokens: tokens });
    return "no-action";
  }
  const picked = proposalHash(rec.proposal);
  const index = candidates.findIndex((c) => proposalHash(c.proposal) === picked);
  const candidate = candidates[index];
  if (!candidate) {
    await finish(ctx, row, "failed", { agent: { ...agent, error: "the selected proposal is not one of the stored candidates" }, agentTokens: tokens });
    return "failed";
  }
  agent.chosen = index;
  const draft = await draftFromAlarm(ctx, row, candidate);
  if (!draft.ok) {
    await finish(ctx, row, "failed", { agent: { ...agent, error: draft.error.message }, agentTokens: tokens });
    return "failed";
  }
  if (ctx.config.alarms.autoShadow) agent.autoShadow = await advanceToShadow(ctx, row, draft.value);
  await finish(ctx, row, "proposed", { agent, agentTokens: tokens, policyId: draft.value.id });
  return "proposed";
}

/** The chosen candidate becomes a DRAFT through the ordinary lifecycle, re-validated here whatever the agent said. */
async function draftFromAlarm(ctx: Ctx, row: AlarmRow, candidate: Candidate): Promise<R<Policy>> {
  const proposal: PolicyProposal = { ...candidate.proposal, suggestedMode: "shadow" };
  const checked = validatePolicyStatic({ id: "pol_candidate", revision: 1, category: proposal.category, title: proposal.title, scope: proposal.scope, conditions: proposal.conditions, onMissingContext: proposal.onMissingContext, action: proposal.action, priority: proposal.priority, expiresAt: proposal.expiresAt, mode: "shadow" });
  if (!checked.ok) return fail(422, "validation_failed", "the chosen candidate no longer passes static validation", checked.issues);
  const actor: Actor = { type: "system", id: `alarm-agent:${row.id}` };
  return txResult(ctx, async (tx) => {
    if (!(await lockApp(tx, row.tenantId, row.applicationId))) return notFound("application");
    let supersedes: string | undefined;
    if (candidate.supersedes) {
      const old = await loadPolicy(tx, row.tenantId, candidate.supersedes);
      // Only a revision of a policy that is still live in this application; otherwise it is proposed on its own.
      if (old && old.applicationId === row.applicationId && (old.status === "SHADOW" || old.status === "ENFORCING")) supersedes = old.id;
    }
    return createDraft(ctx, tx, {
      tenantId: row.tenantId,
      applicationId: row.applicationId,
      proposal,
      source: { kind: row.alarm === "A2" ? "incident-response" : "behavioral-learning", generatedBy: "llm-proposal", ref: `alarm:${row.id}` },
      ...(supersedes ? { supersedes } : {}),
      ...(row.incidentId ? { incidentId: row.incidentId } : {}),
      origin: "alarm",
      actor,
    });
  });
}

/**
 * Opt-in (`alarms.autoShadow`). Validation, then submission, where `authorize` decides; SHADOW only when it allowed
 * the action outright. Never ENFORCING. Each step commits on its own so a refusal leaves the earlier state on record.
 */
async function advanceToShadow(ctx: Ctx, row: AlarmRow, draft: Policy): Promise<Record<string, unknown>> {
  const actor: Actor = { type: "system", id: `alarm-agent:${row.id}` };
  const validated = await txResult(ctx, async (tx) => {
    const current = await loadPolicy(tx, row.tenantId, draft.id, true);
    return current ? validatePolicy(ctx, tx, current, actor) : notFound("policy");
  });
  if (!validated.ok || validated.value.policy.status !== "VALIDATED") return { stage: "validate", status: validated.ok ? validated.value.policy.status : validated.error.code };
  const submitted = await txResult(ctx, async (tx) => {
    const current = await loadPolicy(tx, row.tenantId, draft.id, true);
    return current ? submitPolicy(ctx, tx, current, actor) : notFound("policy");
  });
  if (!submitted.ok) return { stage: "authorize", status: submitted.error.code };
  if (submitted.value.policy.status !== "APPROVED") return { stage: "authorize", status: submitted.value.policy.status, approvalId: submitted.value.approval?.id ?? null };
  const shadow = await txResult(ctx, async (tx) => {
    const current = await loadPolicy(tx, row.tenantId, draft.id, true);
    return current ? activatePolicy(ctx, tx, current, "SHADOW", actor) : notFound("policy");
  });
  if (!shadow.ok) return { stage: "shadow", status: shadow.error.code };
  await afterPolicyChange(ctx, row.tenantId, row.applicationId, actor);
  return { stage: "shadow", status: shadow.value.policy.status, bundleRevision: shadow.value.bundleRevision };
}

/* ───────────── Read API ───────────── */

export function alarmView(row: AlarmRow, withWindow: boolean) {
  const candidates = storedCandidates(row);
  return {
    id: row.id,
    applicationId: row.applicationId,
    drainId: row.drainId,
    alarm: row.alarm,
    name: ALARM_NAMES[row.alarm as AlarmId] ?? row.alarm,
    key: row.key,
    keyKind: row.keyKind,
    severity: row.severity,
    triggerAt: row.triggerAt,
    reason: row.reason,
    goal: row.goal,
    metrics: row.metrics,
    window: { from: row.windowFrom, to: row.windowTo, size: row.window.length, truncated: row.windowTruncated, ...(withWindow ? { entries: row.window } : {}) },
    candidates: candidates.map((c, index) => ({ index, title: c.proposal.title, category: c.proposal.category, action: c.proposal.action.type, basis: c.basis, supersedes: c.supersedes ?? null, ...(withWindow ? { proposal: c.proposal } : {}) })),
    suppressed: row.suppressed,
    lastSuppressedAt: row.lastSuppressedAt,
    incidentId: row.incidentId,
    agent: { status: row.agentStatus, attempts: row.agentAttempts, calledModel: row.agentCalledModel, tokens: row.agentTokens, result: row.agent },
    policyId: row.policyId,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export interface AlarmListQuery {
  limit: number;
  cursor?: string;
  applicationId?: string;
  alarm?: AlarmId;
  status?: AgentStatus;
}

export async function listAlarms(ctx: Ctx, p: UserPrincipal, query: AlarmListQuery): Promise<R<{ items: ReturnType<typeof alarmView>[]; nextCursor: string | null }>> {
  const scope = appScope(p, alarmFirings.applicationId, query.applicationId);
  if (!scope.ok) return scope;
  // An application of another tenant answers like a missing one.
  if (query.applicationId !== undefined) {
    const app = await getApp(ctx.db, p, query.applicationId);
    if (!app.ok) return app;
  }
  const rows = await ctx.db
    .select()
    .from(alarmFirings)
    .where(and(eq(alarmFirings.tenantId, p.tenantId), scope.value, query.alarm ? eq(alarmFirings.alarm, query.alarm) : undefined, query.status ? eq(alarmFirings.agentStatus, query.status) : undefined, cursorWhere(alarmFirings.createdAt, alarmFirings.id, query)))
    .orderBy(desc(alarmFirings.createdAt), desc(alarmFirings.id))
    .limit(query.limit + 1);
  return ok(toPage(rows, query, (r) => ({ k: r.createdAt, id: r.id }), (r) => alarmView(r, false)));
}

export async function getAlarm(ctx: Ctx, p: UserPrincipal, id: string): Promise<R<ReturnType<typeof alarmView>>> {
  const [row] = await ctx.db.select().from(alarmFirings).where(and(eq(alarmFirings.id, id), eq(alarmFirings.tenantId, p.tenantId))).limit(1);
  if (!row || (p.applicationIds !== null && !p.applicationIds.includes(row.applicationId))) return notFound("alarm");
  return ok(alarmView(row, true));
}
