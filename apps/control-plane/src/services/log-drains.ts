import { randomBytes } from "node:crypto";
import { newId, type Queryable } from "@immune/db";
import { logDrainProposals, logDrains } from "@immune/db/schema";
import { closeWindow, createDetectorState, DEFAULT_DETECTOR_CONFIG, type DetectorConfig, type DetectorState, type Finding, ingestEntries, type OriginKind, restoreDetectorState, snapshotDetectorState, type SuggestedAction, userAgentFamily } from "@immune/log-drain/detector";
import { enrichWithGeo } from "@immune/log-drain/geo";
import { networkCidr, parseIp } from "@immune/log-drain/ip";
import { verifyDrainSignature } from "@immune/log-drain/signature";
import { DEFAULT_DRAIN_PARSE_LIMITS, type NormalizedLogEntry, parseVercelLogDrain } from "@immune/log-drain/vercel";
import { validatePolicyStatic } from "@immune/policy-engine";
import { type ConditionLeaf, type PolicyProposal, PolicyProposalSchema, type PolicyStatus } from "@immune/policy-schema";
import { ok } from "@immune/shared-types";
import { and, eq, isNotNull, isNull, lte, sql } from "drizzle-orm";
import { type Actor, audit, type Ctx, fail, lockApp, notFound, type R } from "../core";
import { createDraft, loadPolicy } from "./policies";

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

export const ingestUrlOf = (ctx: Ctx, drainId: string): string => `${ctx.config.publicUrl.replace(/\/+$/, "")}/v1/integrations/vercel/log-drain/${drainId}`;

export function drainView(ctx: Ctx, row: DrainRow) {
  const restored = row.detectorState === null ? null : restoreDetectorState(row.detectorState);
  return {
    id: row.id,
    applicationId: row.applicationId,
    provider: row.provider,
    label: row.label,
    ingestUrl: ingestUrlOf(ctx, row.id),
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
  label: string;
  /** The secret the provider already holds, when the drain was created there first. */
  secret?: string;
  settings: DrainSettings;
  actor: Actor;
  requestId: string;
}

export async function createDrain(ctx: Ctx, input: CreateDrainInput): Promise<{ row: DrainRow; secret: string }> {
  const secret = input.secret ?? randomBytes(32).toString("base64url");
  const [row] = await ctx.db
    .insert(logDrains)
    .values({ id: newId("drn"), tenantId: input.tenantId, applicationId: input.applicationId, provider: "vercel", label: input.label, secret, settings: input.settings, createdBy: `${input.actor.type}:${input.actor.id}`, createdAt: ctx.now() })
    .returning();
  if (!row) throw new Error("log drain insert returned no row");
  await audit(ctx, ctx.db, { tenantId: input.tenantId, actor: input.actor, action: "log-drain.create", resourceType: "log-drain", resourceId: row.id, applicationId: input.applicationId, requestId: input.requestId, detail: { provider: "vercel", label: input.label, secretProvided: input.secret !== undefined, settings: input.settings } });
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
export async function authenticateDrain(ctx: Ctx, drainId: string, rawBody: Uint8Array, signature: string | undefined): Promise<R<DrainRef>> {
  const [row] = await ctx.db.select({ id: logDrains.id, tenantId: logDrains.tenantId, applicationId: logDrains.applicationId, secret: logDrains.secret }).from(logDrains).where(and(eq(logDrains.id, drainId), isNull(logDrains.deletedAt))).limit(1);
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
  if (action === "challenge") return "The detector suggested a challenge. Immune has no challenge action at the edge, so this is proposed as a deny: review before enforcing.";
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

async function lockDrain(tx: Queryable, drain: DrainRef): Promise<DrainRow | null> {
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
  format: "ndjson" | "json-array";
  received: number;
  accepted: number;
  skipped: number;
  late: number;
  findings: number;
  /** Findings for an origin kind this drain is configured not to propose. */
  suppressed: number;
  proposals: ProposalOutcome[];
}

function reportable(row: DrainRow, findings: readonly Finding[]): Finding[] {
  const kinds = row.settings.proposeKinds;
  return kinds === undefined ? [...findings] : findings.filter((f) => kinds.includes(f.kind));
}

export async function ingestVercelBatch(ctx: Ctx, drain: DrainRef, rawBody: Buffer): Promise<R<IngestSummary>> {
  const parsed = parseVercelLogDrain(rawBody.toString("utf8"), DEFAULT_DRAIN_PARSE_LIMITS);
  if (!parsed.ok) return parsed.error.code === "batch_too_large" ? fail(413, "payload_too_large", "log drain batch too large") : fail(400, "validation_failed", "body is neither NDJSON nor a JSON array");
  const report = parsed.value;
  const entries = (ctx.geo ? enrichWithGeo(report.entries, ctx.geo) : report.entries).sort((a, b) => a.timestamp - b.timestamp);
  const skipped = Object.values(report.skipped).reduce((sum, n) => sum + n, 0);

  const result = await ctx.db.transaction(async (tx) => {
    const row = await lockDrain(tx, drain);
    if (!row) return null;
    const state = restoreState(ctx, row);
    const lateBefore = state.droppedLate;
    const detected = ingestEntries(state, entries, detectorOf(row));
    const findings = reportable(row, detected);
    const applied = await applyFindings(ctx, tx, drain, findings);
    await tx
      .update(logDrains)
      .set({
        detectorState: snapshotDetectorState(state),
        windowStart: state.windowStart,
        batches: sql`${logDrains.batches} + 1`,
        entriesReceived: sql`${logDrains.entriesReceived} + ${report.received}`,
        entriesAccepted: sql`${logDrains.entriesAccepted} + ${entries.length}`,
        entriesSkipped: sql`${logDrains.entriesSkipped} + ${skipped}`,
        findings: sql`${logDrains.findings} + ${findings.length}`,
        lastReceivedAt: ctx.now(),
      })
      .where(and(eq(logDrains.id, drain.id), eq(logDrains.tenantId, drain.tenantId)));
    return { findings: findings.length, suppressed: detected.length - findings.length, late: state.droppedLate - lateBefore, applied, openWindowStart: state.windowStart };
  });
  // Deleted between authentication and the lock.
  if (!result) return notFound("log drain");

  const summary: IngestSummary = { drainId: drain.id, format: report.format, received: report.received, accepted: entries.length, skipped, late: result.late, findings: result.findings, suppressed: result.suppressed, proposals: result.applied.outcomes };
  ctx.events.publish({
    type: "log-drain.batch",
    tenantId: drain.tenantId,
    applicationId: drain.applicationId,
    data: { drainId: drain.id, format: report.format, received: report.received, accepted: entries.length, skipped, skippedByReason: report.skipped, late: result.late, findings: result.findings, suppressed: result.suppressed, unrepresentable: result.applied.unrepresentable, openWindowStart: result.openWindowStart, sample: entries.slice(-SAMPLE_LINES).map(sampleLine), sampleOmitted: Math.max(0, entries.length - SAMPLE_LINES) },
  });
  return ok(summary);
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
