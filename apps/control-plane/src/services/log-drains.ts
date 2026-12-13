import { randomBytes } from "node:crypto";
import { newId, type Queryable } from "@fence/db";
import { logDrainProposals, logDrains } from "@fence/db/schema";
import { closeWindow, createDetectorState, DEFAULT_DETECTOR_CONFIG, type DetectorConfig, type DetectorState, type Finding, ingestEntries, type OriginKind, restoreDetectorState, snapshotDetectorState, type SuggestedAction, userAgentFamily } from "@fence/log-drain/detector";
import { enrichWithGeo } from "@fence/log-drain/geo";
import { networkCidr, parseIp } from "@fence/log-drain/ip";
import { verifyDrainSignature } from "@fence/log-drain/signature";
import { DEFAULT_DRAIN_PARSE_LIMITS, type NormalizedLogEntry, parseVercelLogDrain } from "@fence/log-drain/vercel";
import { parseOriginAccessLog } from "@fence/log-sources/origin";
import { validatePolicyStatic } from "@fence/policy-engine";
import { type ConditionLeaf, type PolicyProposal, PolicyProposalSchema, type PolicyStatus } from "@fence/policy-schema";
import { ok } from "@fence/shared-types";
import { and, eq, isNotNull, isNull, lte, sql } from "drizzle-orm";
import { type Actor, audit, type Ctx, fail, lockApp, notFound, type R } from "../core";
import type { FunnelMark } from "@fence/alarms/types";
import { type AlarmBatchSummary, evaluateDrainAlarms, markOf } from "./alarms";
import { alarmCapabilities, baselineWindows, currentManifest, emptyFunnel, type FunnelBatch, type FunnelRuntime, restoreFunnel, runFunnel, snapshotFunnel } from "./log-funnel";
import { createDraft, loadPolicy } from "./policies";
import { requestDrainProposalReviews } from "./slack-reviews";

export type DrainRow = typeof logDrains.$inferSelect;
export type DrainProposalRow = typeof logDrainProposals.$inferSelect;

export type DrainSettings = DrainRow["settings"];

/** Only the window length is per drain; every threshold stays the package default. */
const detectorOf = (row: Pick<DrainRow, "settings">): DetectorConfig => (row.settings.windowSeconds === undefined ? DEFAULT_DETECTOR_CONFIG : { ...DEFAULT_DETECTOR_CONFIG, windowMs: row.settings.windowSeconds * 1000 });
const ORIGIN_KINDS: readonly OriginKind[] = ["country", "cidr", "user-agent"];
const SAMPLE_LINES = 20;
const MAX_SAMPLE_PATH = 120;
/** A proposal whose policy reached one of these is over: the same origin may be proposed again. */
const CLOSED: ReadonlySet<PolicyStatus> = new Set<PolicyStatus>(["REVOKED", "SUPERSEDED"]);
const ACTION_RANK: Record<SuggestedAction, number> = { deny: 2, challenge: 1, log: 0 };
/**
 * `confidence` is mandatory on a policy. This is an ordinal restatement of the detector's own suggestion
 * (block / soften / only watch), not a measured probability.
 */
const CONFIDENCE: Record<SuggestedAction, number> = { deny: 0.8, challenge: 0.6, log: 0.3 };

/** The providers whose logs are pushed to an ingest URL. Each has its own URL and body format; a drain answers only on its own. */
export type PushProvider = "vercel" | "origin";

export const ingestUrlOf = (ctx: Ctx, drainId: string, provider: PushProvider = "vercel"): string => `${ctx.config.publicUrl.replace(/\/+$/, "")}/v1/integrations/${provider}/log-drain/${drainId}`;

export function drainView(ctx: Ctx, row: DrainRow) {
  const restored = row.detectorState === null ? null : restoreDetectorState(row.detectorState);
  return {
    id: row.id,
    applicationId: row.applicationId,
    provider: row.provider,
    label: row.label,
    ingestUrl: ingestUrlOf(ctx, row.id, row.provider === "origin" ? "origin" : "vercel"),
    createdAt: row.createdAt,
    lastReceivedAt: row.lastReceivedAt,
    counters: { batches: row.batches, entriesReceived: row.entriesReceived, entriesAccepted: row.entriesAccepted, entriesSkipped: row.entriesSkipped, findings: row.findings },
    baseline: { windowsLearned: restored?.ok ? restored.value.windowsLearned : 0, windowsRequired: DEFAULT_DETECTOR_CONFIG.minBaselineWindows, openWindowStart: row.windowStart },
    detector: { windowSeconds: detectorOf(row).windowMs / 1000, proposeKinds: row.settings.proposeKinds ?? ORIGIN_KINDS },
  };
}

export interface CreateDrainInput {
  tenantId: string;
  applicationId: string;
  provider?: PushProvider;
  label: string;
  /** The secret the provider already holds, when the drain was created there first. */
  secret?: string;
  settings: DrainSettings;
  actor: Actor;
  requestId: string;
}

export async function createDrain(ctx: Ctx, input: CreateDrainInput): Promise<{ row: DrainRow; secret: string }> {
  const secret = input.secret ?? randomBytes(32).toString("base64url");
  const provider = input.provider ?? "vercel";
  const [row] = await ctx.db
    .insert(logDrains)
    .values({ id: newId("drn"), tenantId: input.tenantId, applicationId: input.applicationId, provider, label: input.label, secret, settings: input.settings, createdBy: `${input.actor.type}:${input.actor.id}`, createdAt: ctx.now() })
    .returning();
  if (!row) throw new Error("log drain insert returned no row");
  await audit(ctx, ctx.db, { tenantId: input.tenantId, actor: input.actor, action: "log-drain.create", resourceType: "log-drain", resourceId: row.id, applicationId: input.applicationId, requestId: input.requestId, detail: { provider, label: input.label, secretProvided: input.secret !== undefined, settings: input.settings } });
  return { row, secret };
}

export interface DrainRef {
  id: string;
  tenantId: string;
  applicationId: string;
}

/**
 * The only lookup without a tenant filter: the caller is the log provider and the drain id is all it has.
 * Every query after this one is scoped by the tenant read here.
 */
export async function authenticateDrain(ctx: Ctx, drainId: string, rawBody: Uint8Array, signature: string | undefined, provider: PushProvider = "vercel"): Promise<R<DrainRef>> {
  const [row] = await ctx.db.select({ id: logDrains.id, tenantId: logDrains.tenantId, applicationId: logDrains.applicationId, secret: logDrains.secret }).from(logDrains).where(and(eq(logDrains.id, drainId), eq(logDrains.provider, provider), isNull(logDrains.deletedAt))).limit(1);
  if (!row) return notFound("log drain");
  // One answer for every signature failure, so a caller cannot tell a drain without a secret from a wrong one.
  if (!verifyDrainSignature(rawBody, signature, row.secret).ok) return fail(403, "forbidden", "invalid drain signature");
  return ok({ id: row.id, tenantId: row.tenantId, applicationId: row.applicationId });
}

interface OriginFinding {
  kind: OriginKind;
  value: string;
  windowStart: number;
  rules: string[];
  /** The finding with the strongest suggested action; its scope and evidence are what gets proposed. */
  lead: Finding;
}

function groupByOrigin(findings: readonly Finding[]): OriginFinding[] {
  const groups = new Map<string, OriginFinding>();
  for (const finding of findings) {
    const { kind, value, evidence, suggestedAction } = finding.proposal;
    const key = JSON.stringify([kind, value, evidence.windowStart]);
    const group = groups.get(key);
    if (!group) {
      groups.set(key, { kind, value, windowStart: evidence.windowStart, rules: [finding.rule], lead: finding });
      continue;
    }
    if (!group.rules.includes(finding.rule)) group.rules.push(finding.rule);
    if (ACTION_RANK[suggestedAction] > ACTION_RANK[group.lead.proposal.suggestedAction]) group.lead = finding;
  }
  return [...groups.values()];
}

function originCondition(kind: OriginKind, value: string): ConditionLeaf {
  if (kind === "country") return { field: "request.country", operator: "in", value: [value] };
  if (kind === "cidr") return { field: "request.ip", operator: "in-cidr", value: [value] };
  return { field: "request.userAgent", operator: "contains", value };
}

const describeOrigin = (kind: OriginKind, value: string): string => (kind === "country" ? `country ${value}` : kind === "cidr" ? `network ${value}` : `user agent "${value}"`);
const percent = (ratio: number): string => `${(ratio * 100).toFixed(1)}%`;

function reviewNote(action: SuggestedAction): string | null {
  if (action === "challenge") return "The detector suggested a challenge. Fence has no challenge action at the edge, so this is proposed as a deny: review before enforcing.";
  if (action === "log") return "The detector suggested logging only: this origin is part of normal traffic or a mainstream browser. It is proposed as a deny in shadow mode; review before enforcing.";
  return null;
}

/** Turns one detected origin into a proposal for the ordinary DRAFT pipeline. Null when the policy language cannot express it. */
export function proposalFor(origin: OriginFinding, drainId: string): PolicyProposal | null {
  const { proposal } = origin.lead;
  const { evidence } = proposal;
  const routes = (proposal.scope?.routes ?? []).map((prefix) => `${prefix}*`);
  const note = reviewNote(proposal.suggestedAction);
  const summary =
    `Window ${new Date(evidence.windowStart).toISOString()} to ${new Date(evidence.windowEnd).toISOString()}: ` +
    `observed ${evidence.observed.requests} of ${evidence.observed.total} requests (${percent(evidence.observed.share)}), ` +
    `${percent(evidence.observed.errorRatio)} errors, ${percent(evidence.observed.sensitiveRatio)} on sensitive paths. ` +
    `Baseline over ${evidence.baseline.windows} windows: share ${percent(evidence.baseline.share)}, ` +
    `overall error ratio ${percent(evidence.baseline.overallErrorRatio)}, overall sensitive ratio ${percent(evidence.baseline.overallSensitiveRatio)}. ` +
    `Sample count ${evidence.sampleCount}. Rules: ${origin.rules.join(", ")}.`;
  const parsed = PolicyProposalSchema.safeParse({
    category: "application",
    title: `Block ${describeOrigin(origin.kind, origin.value)}${routes.length ? " on sensitive paths" : ""}`.slice(0, 200),
    explanation: [proposal.rationale, `Detector suggestion: ${proposal.suggestedAction}.`, note].filter(Boolean).join(" "),
    scope: routes.length ? { routes } : {},
    conditions: originCondition(origin.kind, origin.value),
    action: { type: "deny" },
    evidence: [{ kind: "runtime", summary, ref: `log-drain:${drainId}` }],
    confidence: CONFIDENCE[proposal.suggestedAction],
    suggestedMode: proposal.suggestedAction === "log" ? "shadow" : "enforce",
    limitations: note ? [note] : [],
  });
  if (!parsed.success) return null;
  const candidate = parsed.data;
  const checked = validatePolicyStatic({ id: "pol_candidate", revision: 1, category: candidate.category, title: candidate.title, scope: candidate.scope, conditions: candidate.conditions, action: candidate.action, mode: candidate.suggestedMode });
  return checked.ok ? candidate : null;
}

export interface ProposalOutcome {
  proposalId: string;
  policyId: string;
  kind: OriginKind;
  value: string;
  deduplicated: boolean;
  occurrences: number;
}

/** Caller holds the drain row lock and the application lock. */
async function recordFindings(ctx: Ctx, tx: Queryable, drain: DrainRef, findings: readonly Finding[]): Promise<{ outcomes: ProposalOutcome[]; unrepresentable: number }> {
  const outcomes: ProposalOutcome[] = [];
  let unrepresentable = 0;
  const now = ctx.now();
  const actor: Actor = { type: "system", id: `log-drain:${drain.id}` };
  for (const origin of groupByOrigin(findings)) {
    const { proposal } = origin.lead;
    const evidence = { ...proposal.evidence };
    const [existing] = await tx
      .select()
      .from(logDrainProposals)
      .where(and(eq(logDrainProposals.tenantId, drain.tenantId), eq(logDrainProposals.applicationId, drain.applicationId), eq(logDrainProposals.kind, origin.kind), eq(logDrainProposals.value, origin.value)))
      .for("update");
    const current = existing ? await loadPolicy(tx, drain.tenantId, existing.policyId) : null;
    let outcome: ProposalOutcome;
    if (existing && current && !CLOSED.has(current.status)) {
      const occurrences = existing.occurrences + 1;
      await tx
        .update(logDrainProposals)
        .set({ evidence, rationale: proposal.rationale, rules: [...new Set([...existing.rules, ...origin.rules])], occurrences, lastWindowStart: origin.windowStart, lastSeenAt: now })
        .where(and(eq(logDrainProposals.id, existing.id), eq(logDrainProposals.tenantId, drain.tenantId)));
      outcome = { proposalId: existing.id, policyId: existing.policyId, kind: origin.kind, value: origin.value, deduplicated: true, occurrences };
    } else {
      const candidate = proposalFor(origin, drain.id);
      const draft = candidate ? await createDraft(ctx, tx, { tenantId: drain.tenantId, applicationId: drain.applicationId, proposal: candidate, source: { kind: "behavioral-learning", generatedBy: "deterministic", ref: `log-drain:${drain.id}` }, origin: "log-drain", actor }) : null;
      if (!draft?.ok) {
        unrepresentable++;
        ctx.log.warn({ drainId: drain.id, kind: origin.kind, rules: origin.rules }, "log drain finding cannot be expressed as a policy; skipped");
        continue;
      }
      const fields = { drainId: drain.id, policyId: draft.value.id, rules: origin.rules, suggestedAction: proposal.suggestedAction, requiresReview: proposal.suggestedAction !== "deny", rationale: proposal.rationale, evidence, lastWindowStart: origin.windowStart, lastSeenAt: now };
      const occurrences = (existing?.occurrences ?? 0) + 1;
      const id = existing?.id ?? newId("ldp");
      if (existing) await tx.update(logDrainProposals).set({ ...fields, occurrences }).where(and(eq(logDrainProposals.id, existing.id), eq(logDrainProposals.tenantId, drain.tenantId)));
      else await tx.insert(logDrainProposals).values({ id, tenantId: drain.tenantId, applicationId: drain.applicationId, kind: origin.kind, value: origin.value, occurrences, firstSeenAt: now, ...fields });
      outcome = { proposalId: id, policyId: draft.value.id, kind: origin.kind, value: origin.value, deduplicated: false, occurrences };
    }
    outcomes.push(outcome);
    ctx.events.publish({ type: "log-drain.finding", tenantId: drain.tenantId, applicationId: drain.applicationId, data: { drainId: drain.id, ...outcome, rules: origin.rules, suggestedAction: proposal.suggestedAction, requiresReview: proposal.suggestedAction !== "deny", rationale: proposal.rationale, evidence } });
  }
  return { outcomes, unrepresentable };
}

function restoreState(ctx: Ctx, row: DrainRow): DetectorState {
  if (row.detectorState === null) return createDetectorState();
  const restored = restoreDetectorState(row.detectorState);
  if (restored.ok) return restored.value;
  // A snapshot this code cannot read would otherwise fail every batch of the drain forever; the baseline is relearned instead.
  ctx.log.error({ drainId: row.id }, "log drain detector snapshot is unreadable; starting from an empty baseline");
  return createDetectorState();
}

function restoreFunnelRuntime(ctx: Ctx, row: DrainRow): FunnelRuntime {
  const restored = restoreFunnel(row.funnelState);
  if (restored) return restored;
  ctx.log.error({ drainId: row.id }, "log drain funnel snapshot is unreadable; starting from empty counters");
  return emptyFunnel();
}

export async function lockDrain(tx: Queryable, drain: DrainRef): Promise<DrainRow | null> {
  const [row] = await tx.select().from(logDrains).where(and(eq(logDrains.id, drain.id), eq(logDrains.tenantId, drain.tenantId), isNull(logDrains.deletedAt))).for("update");
  return row ?? null;
}

async function applyFindings(ctx: Ctx, tx: Queryable, drain: DrainRef, findings: readonly Finding[]): Promise<{ outcomes: ProposalOutcome[]; unrepresentable: number }> {
  if (findings.length === 0) return { outcomes: [], unrepresentable: 0 };
  // Two drains of one application may report the same origin; the application lock makes the dedup lookup safe across them.
  if (!(await lockApp(tx, drain.tenantId, drain.applicationId))) return { outcomes: [], unrepresentable: 0 };
  return recordFindings(ctx, tx, drain, findings);
}

function sampleLine(entry: NormalizedLogEntry) {
  const ip = parseIp(entry.ip);
  return {
    at: entry.timestamp,
    method: entry.method,
    path: entry.path.slice(0, MAX_SAMPLE_PATH),
    status: entry.status,
    // The stream shows the network, not the address: it is enough to follow the demo and is what a rule would name.
    network: ip ? networkCidr(ip, ip.version === 4 ? DEFAULT_DETECTOR_CONFIG.ipv4PrefixBits : DEFAULT_DETECTOR_CONFIG.ipv6PrefixBits) : null,
    country: entry.country ?? null,
    userAgent: userAgentFamily(entry.userAgent),
  };
}

export interface IngestSummary {
  drainId: string;
  format: string;
  received: number;
  accepted: number;
  skipped: number;
  late: number;
  findings: number;
  /** Findings for an origin kind this drain is configured not to propose. */
  suppressed: number;
  proposals: ProposalOutcome[];
  /** How the traffic funnel classified this batch. A classification only: nothing is blocked from here. */
  funnel: FunnelBatch;
  /** Alarm triggers evaluated over this batch and the raw buffer; null when alarms are disabled or evaluation failed. */
  alarms: AlarmBatchSummary | null;
}

function reportable(row: DrainRow, findings: readonly Finding[]): Finding[] {
  const kinds = row.settings.proposeKinds;
  return kinds === undefined ? [...findings] : findings.filter((f) => kinds.includes(f.kind));
}

export interface PreparedBatch {
  entries: NormalizedLogEntry[];
  format: string;
  received: number;
  skippedByReason: Record<string, number>;
  /** Source-specific columns written in the same statement as the detector and funnel state. */
  set?: Partial<typeof logDrains.$inferInsert>;
  /** A poll that found nothing writes `set` and stops: no batch is counted and no event is published. */
  quietWhenEmpty?: boolean;
}

/**
 * Everything after a source has produced normalized entries: detector, proposals, funnel, counters and the batch
 * event. `prepare` runs under the drain row lock, so a source can decide there what of its batch is still new;
 * returning null leaves the row untouched.
 */
export async function processBatch(ctx: Ctx, drain: DrainRef, prepare: (row: DrainRow) => PreparedBatch | null): Promise<R<IngestSummary | null>> {
  const result = await ctx.db.transaction(async (tx) => {
    const row = await lockDrain(tx, drain);
    if (!row) return "gone" as const;
    const batch = prepare(row);
    if (!batch) return null;
    if (batch.quietWhenEmpty && batch.received === 0) {
      if (batch.set) await tx.update(logDrains).set(batch.set).where(and(eq(logDrains.id, drain.id), eq(logDrains.tenantId, drain.tenantId)));
      return null;
    }
    const entries = (ctx.geo ? enrichWithGeo(batch.entries, ctx.geo) : batch.entries).sort((a, b) => a.timestamp - b.timestamp);
    const skipped = Object.values(batch.skippedByReason).reduce((sum, n) => sum + n, 0);
    const state = restoreState(ctx, row);
    const lateBefore = state.droppedLate;
    const detected = ingestEntries(state, entries, detectorOf(row));
    const findings = reportable(row, detected);
    const applied = await applyFindings(ctx, tx, drain, findings);
    const funnelRuntime = restoreFunnelRuntime(ctx, row);
    const marks: (FunnelMark | undefined)[] = new Array(entries.length);
    const funnel = runFunnel(funnelRuntime, entries, await currentManifest(tx, drain.tenantId, drain.applicationId), (index, decision) => {
      marks[index] = markOf(decision);
    });
    await tx
      .update(logDrains)
      .set({
        ...batch.set,
        detectorState: snapshotDetectorState(state),
        funnelState: snapshotFunnel(funnelRuntime),
        windowStart: state.windowStart,
        batches: sql`${logDrains.batches} + 1`,
        entriesReceived: sql`${logDrains.entriesReceived} + ${batch.received}`,
        entriesAccepted: sql`${logDrains.entriesAccepted} + ${entries.length}`,
        entriesSkipped: sql`${logDrains.entriesSkipped} + ${skipped}`,
        findings: sql`${logDrains.findings} + ${findings.length}`,
        lastReceivedAt: ctx.now(),
      })
      .where(and(eq(logDrains.id, drain.id), eq(logDrains.tenantId, drain.tenantId)));
    const alarmInput = { provider: row.provider, entries, marks, baseline: baselineWindows(funnelRuntime, Number.POSITIVE_INFINITY), capabilities: alarmCapabilities(row.provider, funnelRuntime.profile) };
    return { provider: row.provider, batch, entries, skipped, findings: findings.length, suppressed: detected.length - findings.length, late: state.droppedLate - lateBefore, applied, openWindowStart: state.windowStart, funnel, autoSubmit: row.settings.autoSubmit === true, alarmInput };
  });
  // Deleted between the caller's lookup and the lock.
  if (result === "gone") return notFound("log drain");
  if (!result) return ok(null);

  const { batch, entries } = result;
  const alarms = await runAlarms(ctx, drain, result.alarmInput);
  const summary: IngestSummary = { drainId: drain.id, format: batch.format, received: batch.received, accepted: entries.length, skipped: result.skipped, late: result.late, findings: result.findings, suppressed: result.suppressed, proposals: result.applied.outcomes, funnel: result.funnel, alarms };
  ctx.events.publish({
    type: "log-drain.batch",
    tenantId: drain.tenantId,
    applicationId: drain.applicationId,
    data: { drainId: drain.id, provider: result.provider, format: batch.format, received: batch.received, accepted: entries.length, skipped: result.skipped, skippedByReason: batch.skippedByReason, late: result.late, findings: result.findings, suppressed: result.suppressed, unrepresentable: result.applied.unrepresentable, openWindowStart: result.openWindowStart, funnel: result.funnel, alarms: alarms ? { fired: alarms.fired, suppressed: alarms.suppressed, dropped: alarms.dropped, buffered: alarms.buffered } : null, sample: entries.slice(-SAMPLE_LINES).map(sampleLine), sampleOmitted: Math.max(0, entries.length - SAMPLE_LINES) },
  });
  if (result.autoSubmit) await requestDrainProposalReviews(ctx, drain, result.applied.outcomes);
  return ok(summary);
}

/** After the batch is committed and outside its transaction: an alarm failure must never fail or roll back the ingest. */
async function runAlarms(ctx: Ctx, drain: DrainRef, input: Parameters<typeof evaluateDrainAlarms>[2]): Promise<AlarmBatchSummary | null> {
  if (!ctx.config.alarms.enabled || input.entries.length === 0) return null;
  try {
    return await evaluateDrainAlarms(ctx, drain, input);
  } catch (e) {
    ctx.log.error({ err: e, drainId: drain.id }, "alarm evaluation failed; the batch itself was recorded");
    return null;
  }
}

export async function ingestVercelBatch(ctx: Ctx, drain: DrainRef, rawBody: Buffer): Promise<R<IngestSummary>> {
  const parsed = parseVercelLogDrain(rawBody.toString("utf8"), DEFAULT_DRAIN_PARSE_LIMITS);
  if (!parsed.ok) return parsed.error.code === "batch_too_large" ? fail(413, "payload_too_large", "log drain batch too large") : fail(400, "validation_failed", "body is neither NDJSON nor a JSON array");
  const report = parsed.value;
  const processed = await processBatch(ctx, drain, () => ({ entries: report.entries, format: report.format, received: report.received, skippedByReason: report.skipped }));
  if (!processed.ok) return processed;
  if (!processed.value) throw new Error("a pushed batch is always processed");
  return ok(processed.value);
}

export async function ingestOriginBatch(ctx: Ctx, drain: DrainRef, rawBody: Buffer): Promise<R<IngestSummary>> {
  const parsed = parseOriginAccessLog(rawBody.toString("utf8"));
  if (!parsed.ok) return parsed.error.code === "batch_too_large" ? fail(413, "payload_too_large", "log drain batch too large") : fail(400, "validation_failed", "body is neither NDJSON nor a JSON array");
  const report = parsed.value;
  const processed = await processBatch(ctx, drain, () => ({ entries: report.entries, format: report.format, received: report.received, skippedByReason: report.skipped }));
  if (!processed.ok) return processed;
  if (!processed.value) throw new Error("a pushed batch is always processed");
  return ok(processed.value);
}

/**
 * A window is only evaluated when a later entry arrives, so a drain that goes quiet would keep its last
 * window open. Closes the windows that are over by the clock and have had no batch for `idleCloseMs`.
 * Runs across tenants like the other maintenance jobs; each drain is then handled under its own tenant.
 */
export async function closeIdleDrainWindows(ctx: Ctx): Promise<{ closed: number; findings: number; proposals: number }> {
  const now = ctx.now();
  const due = await ctx.db
    .select({ id: logDrains.id, tenantId: logDrains.tenantId, applicationId: logDrains.applicationId })
    .from(logDrains)
    // Window length is per drain, so whether the window is over is decided under the lock below.
    .where(and(isNull(logDrains.deletedAt), isNotNull(logDrains.windowStart), lte(logDrains.windowStart, now), lte(logDrains.lastReceivedAt, now - ctx.config.logDrain.idleCloseMs)))
    .limit(500);
  const totals = { closed: 0, findings: 0, proposals: 0 };
  for (const drain of due) {
    await ctx.db.transaction(async (tx) => {
      const row = await lockDrain(tx, drain);
      // Re-checked under the lock: a batch may have arrived since the scan.
      const detector = row ? detectorOf(row) : null;
      if (!row || !detector || row.windowStart === null || row.windowStart > now - detector.windowMs || (row.lastReceivedAt ?? 0) > now - ctx.config.logDrain.idleCloseMs) return;
      const state = restoreState(ctx, row);
      const findings = reportable(row, closeWindow(state, detector));
      const applied = await applyFindings(ctx, tx, drain, findings);
      await tx
        .update(logDrains)
        .set({ detectorState: snapshotDetectorState(state), windowStart: state.windowStart, findings: sql`${logDrains.findings} + ${findings.length}` })
        .where(and(eq(logDrains.id, drain.id), eq(logDrains.tenantId, drain.tenantId)));
      totals.closed++;
      totals.findings += findings.length;
      totals.proposals += applied.outcomes.filter((o) => !o.deduplicated).length;
    });
  }
  return totals;
}
