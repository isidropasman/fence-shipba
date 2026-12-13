import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import {
  type DatadogError,
  type FetchLike,
  datadogPost,
  defaultFetch,
  httpError,
  isHeaderSafe,
  rateLimitResetMs,
} from "./datadog-http";
import { datadogIntakeUrl, parseDatadogSite } from "./datadog-site";
import type { Result } from "./result";

/** Every seeded log carries this tag, so synthetic traffic can always be told apart and excluded. */
export const LAB_SYNTHETIC_TAG = "immune_synthetic:true";

export interface DatadogIntakeLimits {
  maxBatchBytes: number;
  maxBatchEntries: number;
  maxLogBytes: number;
  maxAgeMs: number;
}

/**
 * Documented limits are 5 MB per uncompressed payload, 1000 entries per array, 1 MB per log and 18 hours
 * of age. The byte and age caps sit below them so that a batch built here is never borderline.
 */
export const DATADOG_INTAKE_LIMITS: DatadogIntakeLimits = {
  maxBatchBytes: 4 * 1024 * 1024,
  maxBatchEntries: 1000,
  maxLogBytes: 256 * 1024,
  maxAgeMs: 17 * 60 * 60 * 1000,
};

export interface LabSeedMeta {
  service: string;
  ddsource: string;
  /** Extra `key:value` tags; `LAB_SYNTHETIC_TAG` is always added. */
  ddtags?: readonly string[];
  hostname?: string;
}

export interface LabSeedConfig {
  site: string;
  apiKey: string;
  fetch?: FetchLike;
  timeoutMs?: number;
  /** Epoch ms used as "now" for the age check. Defaults to the wall clock. */
  now?: number;
  limits?: DatadogIntakeLimits;
}

export interface LabIntakeBatches {
  /** Each one is a JSON array ready to POST. */
  batches: string[];
  /** Logs per batch, same order. */
  sizes: number[];
  skipped: { tooOld: number; inFuture: number; oversized: number };
}

export interface LabSeedReport {
  sent: number;
  batches: number;
  skipped: LabIntakeBatches["skipped"];
  tags: string[];
}

export interface LabSeedFailure {
  error: DatadogError;
  /** Logs accepted by Datadog before the failing batch. */
  sent: number;
}

const TAG = /^[a-z][a-z0-9_./-]{0,99}(:[A-Za-z0-9_./:-]{1,100})?$/;
const NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_RESPONSE_BYTES = 64 * 1024;

function resolveTags(meta: LabSeedMeta): Result<string[], DatadogError> {
  const invalid = (detail: string): Result<string[], DatadogError> => ({
    ok: false,
    error: { code: "invalid_config", detail },
  });
  if (!NAME.test(meta.service)) return invalid("service must be 1 to 100 characters of [A-Za-z0-9_.-]");
  if (!NAME.test(meta.ddsource)) return invalid("ddsource must be 1 to 100 characters of [A-Za-z0-9_.-]");
  if (meta.hostname !== undefined && !NAME.test(meta.hostname)) {
    return invalid("hostname must be 1 to 100 characters of [A-Za-z0-9_.-]");
  }
  const extra = meta.ddtags ?? [];
  // A comma or space inside a tag would split it into tags the caller never wrote.
  if (extra.length > 20 || extra.some((tag) => !TAG.test(tag))) {
    return invalid("ddtags must be at most 20 tags shaped key:value without commas or spaces");
  }
  return { ok: true, value: [...new Set([LAB_SYNTHETIC_TAG, ...extra])] };
}

function intakeLog(entry: NormalizedLogEntry, meta: LabSeedMeta, ddtags: string): Record<string, unknown> {
  const client: Record<string, unknown> = { ip: entry.ip };
  if (entry.country !== undefined) client.geoip = { country: { iso_code: entry.country } };
  const http: Record<string, unknown> = {
    method: entry.method,
    status_code: entry.status,
    url_details: { path: entry.path },
  };
  if (entry.userAgent !== undefined) http.useragent = entry.userAgent;
  const log: Record<string, unknown> = {
    ddsource: meta.ddsource,
    ddtags,
    service: meta.service,
    message: `${entry.method} ${entry.path} ${entry.status}`,
    timestamp: new Date(entry.timestamp).toISOString(),
    http,
    network: { client },
  };
  if (meta.hostname !== undefined) log.hostname = meta.hostname;
  return log;
}

export function buildLabIntakeBatches(
  entries: readonly NormalizedLogEntry[],
  meta: LabSeedMeta,
  options: { now?: number; limits?: DatadogIntakeLimits } = {},
): Result<LabIntakeBatches & { tags: string[] }, DatadogError> {
  const tags = resolveTags(meta);
  if (!tags.ok) return tags;
  const limits = options.limits ?? DATADOG_INTAKE_LIMITS;
  const now = options.now ?? Date.now();
  const ddtags = tags.value.join(",");
  const out: LabIntakeBatches = { batches: [], sizes: [], skipped: { tooOld: 0, inFuture: 0, oversized: 0 } };
  let current: string[] = [];
  let currentBytes = 2;
  const flush = (): void => {
    if (current.length === 0) return;
    out.batches.push(`[${current.join(",")}]`);
    out.sizes.push(current.length);
    current = [];
    currentBytes = 2;
  };
  for (const entry of entries) {
    // Datadog rejects a log whose date is older than 18 hours, and does so after answering 202.
    if (entry.timestamp < now - limits.maxAgeMs) {
      out.skipped.tooOld += 1;
      continue;
    }
    if (entry.timestamp > now) {
      out.skipped.inFuture += 1;
      continue;
    }
    const serialized = JSON.stringify(intakeLog(entry, meta, ddtags));
    const bytes = Buffer.byteLength(serialized, "utf8");
    if (bytes > limits.maxLogBytes || bytes + 2 > limits.maxBatchBytes) {
      out.skipped.oversized += 1;
      continue;
    }
    if (current.length >= limits.maxBatchEntries || currentBytes + bytes + 1 > limits.maxBatchBytes) flush();
    current.push(serialized);
    currentBytes += bytes + 1;
  }
  flush();
  return { ok: true, value: { ...out, tags: tags.value } };
}

/**
 * Laboratory utility: fills an empty test account with HTTP logs so the pull path has something to read.
 * Not part of the product path — Immune never writes to a customer's Datadog.
 */
export async function labSeedDatadogLogs(
  config: LabSeedConfig,
  entries: readonly NormalizedLogEntry[],
  meta: LabSeedMeta,
): Promise<Result<LabSeedReport, LabSeedFailure>> {
  const fail = (error: DatadogError, sent = 0): Result<LabSeedReport, LabSeedFailure> => ({
    ok: false,
    error: { error, sent },
  });
  const site = parseDatadogSite(config.site);
  if (!site.ok) return fail(site.error);
  if (!isHeaderSafe(config.apiKey)) {
    return fail({ code: "invalid_config", detail: "apiKey must be a non-empty header-safe string" });
  }
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    return fail({ code: "invalid_config", detail: "timeoutMs must be a positive integer" });
  }
  const built = buildLabIntakeBatches(entries, meta, { now: config.now, limits: config.limits });
  if (!built.ok) return fail(built.error);

  let sent = 0;
  for (const [index, body] of built.value.batches.entries()) {
    const response = await datadogPost({
      fetch: config.fetch ?? defaultFetch,
      url: datadogIntakeUrl(site.value),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "DD-API-KEY": config.apiKey,
      },
      body,
      timeoutMs,
      maxResponseBytes: MAX_RESPONSE_BYTES,
      secrets: [config.apiKey],
    });
    if (!response.ok) return fail(response.error, sent);
    if (response.value.status === 429) {
      return fail(
        { code: "rate_limited", retryAfterMs: rateLimitResetMs(response.value.headers), attempts: 1 },
        sent,
      );
    }
    if (response.value.status < 200 || response.value.status > 299) {
      return fail(httpError(response.value, [config.apiKey]), sent);
    }
    sent += built.value.sizes[index] ?? 0;
  }
  return {
    ok: true,
    value: {
      sent,
      batches: built.value.batches.length,
      skipped: built.value.skipped,
      tags: built.value.tags,
    },
  };
}
