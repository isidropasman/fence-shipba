import { newId } from "@immune/db";
import { logDrains } from "@immune/db/schema";
import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import { type DatadogSkipReason, mapDatadogEvent, searchDatadogLogs } from "@immune/log-sources/datadog";
import type { DatadogError } from "@immune/log-sources/datadog-http";
import { and, eq, isNotNull, isNull, lte } from "drizzle-orm";
import { z } from "zod";
import { ok } from "@immune/shared-types";
import { type Actor, audit, type Ctx, fail, type R } from "../core";
import { type DrainRow, type DrainSettings, drainView, processBatch } from "./log-drains";

const MAX_SEEN_IDS = 20_000;
const MAX_WARNINGS = 5;

const pullErrorSchema = z.object({ code: z.string(), status: z.number().optional(), detail: z.string(), at: z.number() });
const pullStateSchema = z.object({
  /** Everything before this instant has been searched and processed. */
  cursor: z.number(),
  /** The last search was cut by the event cap: the next one starts exactly at the cursor instead of re-reading the overlap. */
  resumeExact: z.boolean(),
  /** Event ids already processed with a timestamp inside the overlap, as `[id, timestamp]`. */
  seen: z.array(z.tuple([z.string(), z.number()])),
  status: z.enum(["never-run", "ok", "error", "rate-limited"]),
  consecutiveFailures: z.number().int().nonnegative(),
  lastPullAt: z.number().nullable(),
  lastError: pullErrorSchema.nullable(),
  lastRun: z.object({ from: z.number(), to: z.number(), events: z.number(), accepted: z.number(), duplicates: z.number(), lateWithoutId: z.number(), truncated: z.string().nullable(), warnings: z.array(z.string()) }).nullable(),
});
type PullState = z.infer<typeof pullStateSchema>;

const initialState = (cursor: number): PullState => ({ cursor, resumeExact: false, seen: [], status: "never-run", consecutiveFailures: 0, lastPullAt: null, lastError: null, lastRun: null });

/** Null for a row that is not a readable pull source. */
function pullStateOf(row: Pick<DrainRow, "pullState">): PullState | null {
  const parsed = pullStateSchema.safeParse(row.pullState);
  return parsed.success ? parsed.data : null;
}

const intervalOf = (ctx: Ctx, row: Pick<DrainRow, "settings">): number => (row.settings.pullIntervalSeconds === undefined ? ctx.config.logSources.pullIntervalMs : row.settings.pullIntervalSeconds * 1000);

export function sourceView(ctx: Ctx, row: DrainRow) {
  const { ingestUrl: _ingestUrl, ...common } = drainView(ctx, row);
  const state = pullStateOf(row);
  const datadog = row.settings.datadog;
  return {
    ...common,
    mode: "pull" as const,
    datadog: datadog ? { site: datadog.site, query: datadog.query, indexes: datadog.indexes ?? [] } : null,
    pull: {
      status: state?.status ?? "error",
      intervalSeconds: intervalOf(ctx, row) / 1000,
      cursor: state?.cursor ?? null,
      nextPullAt: row.nextPullAt,
      lastPullAt: state?.lastPullAt ?? null,
      consecutiveFailures: state?.consecutiveFailures ?? 0,
      lastError: state ? state.lastError : { code: "invalid_state", detail: "stored pull state is unreadable; remove and register the source again", at: row.createdAt },
      lastRun: state?.lastRun ?? null,
    },
  };
}

export interface CreateSourceInput {
  tenantId: string;
  applicationId: string;
  label: string;
  site: string;
  apiKey: string;
  applicationKey: string;
  query: string;
  indexes?: string[];
  lookbackMinutes: number;
  pullIntervalSeconds?: number;
  detector: Pick<DrainSettings, "windowSeconds" | "proposeKinds">;
  actor: Actor;
  requestId: string;
}

export async function createDatadogSource(ctx: Ctx, input: CreateSourceInput): Promise<DrainRow> {
  const now = ctx.now();
  const settings: DrainSettings = { ...input.detector, datadog: { site: input.site, query: input.query, ...(input.indexes?.length ? { indexes: input.indexes } : {}) }, ...(input.pullIntervalSeconds === undefined ? {} : { pullIntervalSeconds: input.pullIntervalSeconds }) };
  const [row] = await ctx.db
    .insert(logDrains)
    .values({ id: newId("lsr"), tenantId: input.tenantId, applicationId: input.applicationId, provider: "datadog", label: input.label, secret: "", settings, credentials: { apiKey: input.apiKey, applicationKey: input.applicationKey }, pullState: initialState(now - input.lookbackMinutes * 60_000), nextPullAt: now, createdBy: `${input.actor.type}:${input.actor.id}`, createdAt: now })
    .returning();
  if (!row) throw new Error("log source insert returned no row");
  await audit(ctx, ctx.db, { tenantId: input.tenantId, actor: input.actor, action: "log-source.create", resourceType: "log-source", resourceId: row.id, applicationId: input.applicationId, requestId: input.requestId, detail: { provider: "datadog", label: input.label, site: input.site, query: input.query, indexes: input.indexes ?? [], lookbackMinutes: input.lookbackMinutes, detector: input.detector } });
  return row;
}

/**
 * One search for a single recent event before the keys are stored, so keys Datadog refuses are reported to the
 * person registering the source instead of surfacing in the first background pull. Anything other than an explicit
 * refusal (a rate limit, a timeout) does not block registration: the pull job retries on its own.
 */
export async function probeDatadog(ctx: Ctx, input: Pick<CreateSourceInput, "site" | "apiKey" | "applicationKey" | "query" | "indexes">): Promise<R<{ status: "ok" | "unverified"; detail: string | null }>> {
  const now = ctx.now();
  const searched = await searchDatadogLogs({ site: input.site, apiKey: input.apiKey, applicationKey: input.applicationKey, fetch: ctx.externalFetch, maxEvents: 1, pageLimit: 1, maxPages: 1, maxRateLimitRetries: 0 }, { query: input.query, from: now - 60_000, to: now, indexes: input.indexes });
  if (searched.ok) return ok({ status: "ok", detail: null });
  const error = describeError(searched.error, now);
  if (searched.error.code === "http" && [400, 401, 403].includes(searched.error.status)) return fail(400, "validation_failed", `Datadog refused the search (HTTP ${searched.error.status}): check the keys, the site and the query`, { datadog: error.detail.slice(0, 300) });
  if (searched.error.code === "invalid_config" || searched.error.code === "invalid_site") return fail(400, "validation_failed", `invalid Datadog configuration: ${error.detail}`.slice(0, 300));
  return ok({ status: "unverified", detail: `${error.code}: ${error.detail}`.slice(0, 300) });
}

function describeError(error: DatadogError, at: number): z.infer<typeof pullErrorSchema> {
  switch (error.code) {
    case "http":
      return { code: "http", status: error.status, detail: error.detail || `Datadog answered ${error.status}`, at };
    case "rate_limited":
      return { code: "rate_limited", status: 429, detail: error.retryAfterMs === null ? "Datadog rate limit reached" : `Datadog rate limit reached; reset in ${Math.ceil(error.retryAfterMs / 1000)} s`, at };
    case "timeout":
      return { code: "timeout", detail: `no answer within ${error.timeoutMs} ms`, at };
    case "response_too_large":
      return { code: "response_too_large", detail: `response larger than ${error.limit} bytes`, at };
    case "invalid_site":
      return { code: "invalid_site", detail: "site is not one of the supported Datadog sites", at };
    default:
      return { code: error.code, detail: error.detail, at };
  }
}

export type PullOutcome = "pulled" | "empty" | "failed" | "skipped";

/**
 * One search from the stored cursor to "now minus the indexing margin". The provider call happens outside any
 * transaction; the batch is then applied under the row lock only if the cursor is still the one the search started
 * from, so a retry or a second worker can never count the same events twice.
 */
async function pullOne(ctx: Ctx, row: DrainRow): Promise<{ outcome: PullOutcome; accepted: number }> {
  const state = pullStateOf(row);
  const datadog = row.settings.datadog;
  const credentials = row.credentials;
  const now = ctx.now();
  const cfg = ctx.config.logSources;
  const where = and(eq(logDrains.id, row.id), eq(logDrains.tenantId, row.tenantId), isNull(logDrains.deletedAt));
  if (!state || !datadog || !credentials?.apiKey || !credentials.applicationKey) {
    await ctx.db.update(logDrains).set({ nextPullAt: now + cfg.maxBackoffMs }).where(where);
    ctx.log.error({ sourceId: row.id }, "log source row is incomplete; not pulled");
    return { outcome: "failed", accepted: 0 };
  }
  const to = now - cfg.indexingMarginMs;
  const from = state.resumeExact ? state.cursor : Math.max(0, state.cursor - cfg.overlapMs);
  const interval = intervalOf(ctx, row);
  if (to <= state.cursor) {
    await ctx.db.update(logDrains).set({ nextPullAt: now + interval }).where(where);
    return { outcome: "skipped", accepted: 0 };
  }

  const searched = await searchDatadogLogs(
    // Rate limits are handled by rescheduling the source, never by sleeping inside the job.
    { site: datadog.site, apiKey: credentials.apiKey, applicationKey: credentials.applicationKey, fetch: ctx.externalFetch, maxEvents: cfg.maxEventsPerRun, maxRateLimitRetries: 0 },
    { query: datadog.query, from, to, indexes: datadog.indexes },
  );
  if (!searched.ok) {
    const failures = state.consecutiveFailures + 1;
    const backoff = Math.min(interval * 2 ** Math.min(failures, 10), cfg.maxBackoffMs);
    const wait = searched.error.code === "rate_limited" && searched.error.retryAfterMs !== null ? Math.min(Math.max(searched.error.retryAfterMs, 1000), cfg.maxBackoffMs) : backoff;
    const next: PullState = { ...state, status: searched.error.code === "rate_limited" ? "rate-limited" : "error", consecutiveFailures: failures, lastPullAt: now, lastError: describeError(searched.error, now) };
    await ctx.db.update(logDrains).set({ pullState: next, nextPullAt: now + wait }).where(where);
    ctx.log.warn({ sourceId: row.id, code: searched.error.code, failures }, "log source pull failed");
    return { outcome: "failed", accepted: 0 };
  }

  const skippedByReason: Partial<Record<DatadogSkipReason, number>> = {};
  const skip = (reason: DatadogSkipReason) => {
    skippedByReason[reason] = (skippedByReason[reason] ?? 0) + 1;
  };
  const candidates: { entry: NormalizedLogEntry; id: string | undefined }[] = [];
  for (const event of searched.value.events) {
    const mapped = mapDatadogEvent(event, {}, { now });
    if (mapped.ok) candidates.push({ entry: mapped.value, id: mapped.id });
    else skip(mapped.error);
  }
  candidates.sort((a, b) => a.entry.timestamp - b.entry.timestamp);
  const truncated = searched.value.truncated;
  const lastSeen = candidates[candidates.length - 1]?.entry.timestamp;

  let superseded = false;
  const processed = await processBatch(ctx, row, (locked) => {
    const current = pullStateOf(locked);
    // Another run already moved this source on; whatever this search found is covered by it.
    if (!current || current.cursor !== state.cursor) {
      superseded = true;
      return null;
    }
    const seen = new Map(current.seen);
    const fresh: NormalizedLogEntry[] = [];
    // Events of the overlap already processed by an earlier run, and events of the overlap without an id, which cannot
    // be told from one already processed. Every run that overlaps them sees them again, so they are reported in
    // `lastRun` and kept out of the received and skipped counters.
    let duplicates = 0;
    let lateWithoutId = 0;
    for (const candidate of candidates) {
      if (candidate.id === undefined) {
        if (candidate.entry.timestamp < current.cursor) lateWithoutId++;
        else fresh.push(candidate.entry);
        continue;
      }
      if (seen.has(candidate.id)) {
        duplicates++;
        continue;
      }
      seen.set(candidate.id, candidate.entry.timestamp);
      fresh.push(candidate.entry);
    }
    // A cut search only proves coverage up to the last event it returned.
    let cursor = truncated === null ? to : Math.max(current.cursor, lastSeen ?? current.cursor);
    // Guard against more events on one millisecond than a run may read: without this the same page would repeat forever.
    if (truncated !== null && cursor === current.cursor && fresh.length === 0) cursor += 1;
    const keepFrom = cursor - cfg.overlapMs;
    const kept = [...seen].filter(([, at]) => at >= keepFrom).slice(-MAX_SEEN_IDS);
    const next: PullState = {
      cursor,
      resumeExact: truncated !== null,
      seen: kept,
      status: "ok",
      consecutiveFailures: 0,
      lastPullAt: now,
      lastError: null,
      lastRun: { from, to, events: searched.value.events.length, accepted: fresh.length, duplicates, lateWithoutId, truncated, warnings: searched.value.warnings.slice(0, MAX_WARNINGS) },
    };
    // A cut search has more waiting: it runs again on the next tick instead of after the interval.
    return { entries: fresh, format: "datadog-search", received: searched.value.events.length - duplicates - lateWithoutId, skippedByReason: { ...skippedByReason }, set: { pullState: next, nextPullAt: truncated === null ? now + interval : now }, quietWhenEmpty: true };
  });
  if (!processed.ok) return { outcome: "skipped", accepted: 0 };
  if (!processed.value) return { outcome: superseded ? "skipped" : "empty", accepted: 0 };
  return { outcome: "pulled", accepted: processed.value.accepted };
}

/** Worker job. Re-derives its work from the database: every pull source whose next pull is due. */
export async function pullLogSources(ctx: Ctx): Promise<{ due: number; pulled: number; empty: number; failed: number; skipped: number; entries: number }> {
  const now = ctx.now();
  const due = await ctx.db
    .select()
    .from(logDrains)
    .where(and(eq(logDrains.provider, "datadog"), isNull(logDrains.deletedAt), isNotNull(logDrains.nextPullAt), lte(logDrains.nextPullAt, now)))
    .orderBy(logDrains.nextPullAt)
    .limit(50);
  const totals = { due: due.length, pulled: 0, empty: 0, failed: 0, skipped: 0, entries: 0 };
  for (const row of due) {
    const result = await pullOne(ctx, row);
    totals[result.outcome]++;
    totals.entries += result.accepted;
  }
  return totals;
}
