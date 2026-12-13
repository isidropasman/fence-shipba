import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import { z } from "zod";
import {
  type DatadogError,
  type FetchLike,
  datadogPost,
  defaultFetch,
  defaultSleep,
  httpError,
  isHeaderSafe,
  rateLimitResetMs,
} from "./datadog-http";
import { datadogSearchUrl, parseDatadogSite } from "./datadog-site";
import { fieldMappingSchema, isRecord, readFirst } from "./fields";
import { type NormalizeOptions, type NormalizeSkipReason, normalizeFields } from "./normalize";
import type { Result } from "./result";

export const datadogFieldMappingSchema = fieldMappingSchema
  .partial()
  .strict()
  .refine((mapping) => mapping.timestamp === undefined || mapping.timestampFormat !== undefined, {
    message: "timestampFormat is required when timestamp is remapped",
  });

/**
 * Paths are resolved against the log's custom attributes (`data[].attributes.attributes`). Without a
 * `timestamp` path the event's own indexed timestamp is used.
 */
export type DatadogFieldMapping = z.infer<typeof datadogFieldMappingSchema>;

export const DEFAULT_DATADOG_FIELD_MAPPING = {
  ip: "network.client.ip",
  method: "http.method",
  path: ["http.url_details.path", "http.url"],
  status: "http.status_code",
  userAgent: "http.useragent",
  country: "network.client.geoip.country.iso_code",
} as const satisfies DatadogFieldMapping;

const eventSchema = z.object({
  id: z.string().max(256).optional(),
  attributes: z.object({
    // Documented as an ISO 8601 date-time; epoch milliseconds are accepted in case a client library
    // or a format drift delivers a number.
    timestamp: z.union([z.string(), z.number()]).optional(),
    attributes: z.record(z.unknown()).optional(),
  }),
});

export type DatadogSkipReason = NormalizeSkipReason | "invalid_event" | "duplicate";

export type DatadogMapOutcome =
  | { ok: true; value: NormalizedLogEntry; id: string | undefined }
  | { ok: false; error: DatadogSkipReason };

export function mapDatadogEvent(
  event: unknown,
  mapping: DatadogFieldMapping = {},
  options: NormalizeOptions = {},
): DatadogMapOutcome {
  const parsed = eventSchema.safeParse(event);
  if (!parsed.success) return { ok: false, error: "invalid_event" };
  const custom = parsed.data.attributes.attributes ?? {};
  const merged = { ...DEFAULT_DATADOG_FIELD_MAPPING, ...mapping };
  const eventTimestamp = parsed.data.attributes.timestamp;
  const remapped = mapping.timestamp !== undefined && mapping.timestampFormat !== undefined;
  const outcome = normalizeFields(
    {
      timestamp: remapped ? readFirst(custom, mapping.timestamp) : eventTimestamp,
      ip: readFirst(custom, merged.ip),
      method: readFirst(custom, merged.method),
      path: readFirst(custom, merged.path),
      status: readFirst(custom, merged.status),
      userAgent: readFirst(custom, merged.userAgent),
      country: readFirst(custom, merged.country),
      asn: readFirst(custom, merged.asn),
    },
    remapped && mapping.timestampFormat !== undefined
      ? mapping.timestampFormat
      : typeof eventTimestamp === "number"
        ? "epoch-ms"
        : "iso8601",
    options,
  );
  return outcome.ok ? { ok: true, value: outcome.value, id: parsed.data.id } : outcome;
}

export interface DatadogSearchConfig {
  site: string;
  apiKey: string;
  applicationKey: string;
  fetch?: FetchLike;
  sleep?: (ms: number) => Promise<void>;
  timeoutMs?: number;
  /** Events per request, 1 to 1000. */
  pageLimit?: number;
  maxPages?: number;
  maxEvents?: number;
  maxResponseBytes?: number;
  maxRateLimitRetries?: number;
  /** A 429 whose reset is further away than this is returned as `rate_limited` instead of waited for. */
  maxRateLimitWaitMs?: number;
}

export const DEFAULT_DATADOG_SEARCH_LIMITS = {
  timeoutMs: 15_000,
  pageLimit: 1000,
  maxPages: 20,
  maxEvents: 20_000,
  maxResponseBytes: 32 * 1024 * 1024,
  maxRateLimitRetries: 3,
  maxRateLimitWaitMs: 30_000,
} as const;

const MAX_PAGE_LIMIT = 1000;
const MAX_QUERY_LENGTH = 2000;
const RATE_LIMIT_FALLBACK_WAIT_MS = 1000;

export interface DatadogSearchQuery {
  /** Datadog log search syntax, e.g. `service:web @http.status_code:[400 TO 599]`. */
  query: string;
  /** Epoch milliseconds, inclusive lower bound. */
  from: number;
  /** Epoch milliseconds. */
  to: number;
  indexes?: readonly string[];
}

export interface DatadogSearchResult {
  events: unknown[];
  pages: number;
  /** Set when a cap stopped the search while Datadog still had results. */
  truncated: "max_pages" | "max_events" | null;
  warnings: string[];
}

const searchResponseSchema = z.object({
  data: z.array(z.unknown()).optional(),
  meta: z
    .object({
      page: z.object({ after: z.string().min(1).max(4096).optional() }).optional(),
      status: z.string().optional(),
      warnings: z
        .array(
          z.object({
            code: z.string().optional(),
            title: z.string().optional(),
            detail: z.string().optional(),
          }),
        )
        .optional(),
    })
    .optional(),
});

interface Resolved {
  url: string;
  headers: Record<string, string>;
  secrets: readonly string[];
  fetch: FetchLike;
  sleep: (ms: number) => Promise<void>;
  timeoutMs: number;
  pageLimit: number;
  maxPages: number;
  maxEvents: number;
  maxResponseBytes: number;
  maxRateLimitRetries: number;
  maxRateLimitWaitMs: number;
}

const POSITIVE_LIMITS = [
  "timeoutMs",
  "pageLimit",
  "maxPages",
  "maxEvents",
  "maxResponseBytes",
  "maxRateLimitWaitMs",
] as const;

function resolveConfig(config: DatadogSearchConfig): Result<Resolved, DatadogError> {
  const invalid = (detail: string): Result<Resolved, DatadogError> => ({
    ok: false,
    error: { code: "invalid_config", detail },
  });
  const site = parseDatadogSite(config.site);
  if (!site.ok) return site;
  if (!isHeaderSafe(config.apiKey) || !isHeaderSafe(config.applicationKey)) {
    return invalid("apiKey and applicationKey must be non-empty header-safe strings");
  }
  const limits = {
    timeoutMs: config.timeoutMs ?? DEFAULT_DATADOG_SEARCH_LIMITS.timeoutMs,
    pageLimit: config.pageLimit ?? DEFAULT_DATADOG_SEARCH_LIMITS.pageLimit,
    maxPages: config.maxPages ?? DEFAULT_DATADOG_SEARCH_LIMITS.maxPages,
    maxEvents: config.maxEvents ?? DEFAULT_DATADOG_SEARCH_LIMITS.maxEvents,
    maxResponseBytes: config.maxResponseBytes ?? DEFAULT_DATADOG_SEARCH_LIMITS.maxResponseBytes,
    maxRateLimitWaitMs: config.maxRateLimitWaitMs ?? DEFAULT_DATADOG_SEARCH_LIMITS.maxRateLimitWaitMs,
    maxRateLimitRetries: config.maxRateLimitRetries ?? DEFAULT_DATADOG_SEARCH_LIMITS.maxRateLimitRetries,
  };
  for (const name of POSITIVE_LIMITS) {
    if (!Number.isSafeInteger(limits[name]) || limits[name] < 1) {
      return invalid(`${name} must be a positive integer`);
    }
  }
  if (!Number.isSafeInteger(limits.maxRateLimitRetries) || limits.maxRateLimitRetries < 0) {
    return invalid("maxRateLimitRetries must be a non-negative integer");
  }
  return {
    ok: true,
    value: {
      ...limits,
      pageLimit: Math.min(limits.pageLimit, MAX_PAGE_LIMIT),
      url: datadogSearchUrl(site.value),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "DD-API-KEY": config.apiKey,
        "DD-APPLICATION-KEY": config.applicationKey,
      },
      secrets: [config.apiKey, config.applicationKey],
      fetch: config.fetch ?? defaultFetch,
      sleep: config.sleep ?? defaultSleep,
    },
  };
}

function validateQuery(query: DatadogSearchQuery): Result<true, DatadogError> {
  const invalid = (detail: string): Result<true, DatadogError> => ({
    ok: false,
    error: { code: "invalid_config", detail },
  });
  if (query.query.trim().length === 0 || query.query.length > MAX_QUERY_LENGTH) {
    return invalid(`query must be 1 to ${MAX_QUERY_LENGTH} characters`);
  }
  if (!Number.isSafeInteger(query.from) || !Number.isSafeInteger(query.to) || query.from < 0) {
    return invalid("from and to must be epoch milliseconds");
  }
  if (query.from >= query.to) return invalid("from must be earlier than to");
  if (query.indexes?.some((index) => index.length === 0 || index.length > 200)) {
    return invalid("indexes must be non-empty names");
  }
  return { ok: true, value: true };
}

type Page = z.infer<typeof searchResponseSchema>;

async function fetchPage(resolved: Resolved, body: string): Promise<Result<Page, DatadogError>> {
  for (let attempt = 0; ; attempt++) {
    const response = await datadogPost({
      fetch: resolved.fetch,
      url: resolved.url,
      headers: resolved.headers,
      body,
      timeoutMs: resolved.timeoutMs,
      maxResponseBytes: resolved.maxResponseBytes,
      secrets: resolved.secrets,
    });
    if (!response.ok) return response;
    if (response.value.status === 429) {
      const reset = rateLimitResetMs(response.value.headers);
      const wait = reset ?? RATE_LIMIT_FALLBACK_WAIT_MS * 2 ** attempt;
      if (attempt >= resolved.maxRateLimitRetries || wait > resolved.maxRateLimitWaitMs) {
        return { ok: false, error: { code: "rate_limited", retryAfterMs: reset, attempts: attempt + 1 } };
      }
      await resolved.sleep(wait);
      continue;
    }
    if (response.value.status < 200 || response.value.status > 299) {
      return { ok: false, error: httpError(response.value, resolved.secrets) };
    }
    let json: unknown;
    try {
      json = JSON.parse(response.value.text);
    } catch {
      return { ok: false, error: { code: "invalid_response", detail: "body is not JSON" } };
    }
    const parsed = searchResponseSchema.safeParse(json);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      return {
        ok: false,
        error: {
          code: "invalid_response",
          detail: `${issue?.path.join(".") ?? ""}: ${issue?.code ?? "unexpected shape"}`,
        },
      };
    }
    return { ok: true, value: parsed.data };
  }
}

export async function searchDatadogLogs(
  config: DatadogSearchConfig,
  query: DatadogSearchQuery,
): Promise<Result<DatadogSearchResult, DatadogError>> {
  const resolved = resolveConfig(config);
  if (!resolved.ok) return resolved;
  const valid = validateQuery(query);
  if (!valid.ok) return valid;

  const filter: Record<string, unknown> = {
    query: query.query,
    from: new Date(query.from).toISOString(),
    to: new Date(query.to).toISOString(),
  };
  if (query.indexes !== undefined && query.indexes.length > 0) filter.indexes = [...query.indexes];

  const result: DatadogSearchResult = { events: [], pages: 0, truncated: null, warnings: [] };
  let cursor: string | undefined;
  for (;;) {
    const limit = Math.min(resolved.value.pageLimit, resolved.value.maxEvents - result.events.length);
    const page = await fetchPage(
      resolved.value,
      JSON.stringify({
        filter,
        sort: "timestamp",
        page: cursor === undefined ? { limit } : { limit, cursor },
      }),
    );
    if (!page.ok) return page;
    result.pages += 1;
    const data = page.value.data ?? [];
    result.events.push(...data.slice(0, limit));
    if (page.value.meta?.status === "timeout") result.warnings.push("search_timeout: partial results");
    for (const warning of page.value.meta?.warnings ?? []) {
      result.warnings.push(
        [warning.code, warning.title, warning.detail].filter(Boolean).join(": ").slice(0, 300),
      );
    }
    cursor = page.value.meta?.page?.after;
    if (cursor === undefined || data.length === 0) return { ok: true, value: result };
    if (result.events.length >= resolved.value.maxEvents) {
      result.truncated = "max_events";
      return { ok: true, value: result };
    }
    if (result.pages >= resolved.value.maxPages) {
      result.truncated = "max_pages";
      return { ok: true, value: result };
    }
  }
}

export interface DatadogPullReport {
  /** Ascending by timestamp, ready for the detector. */
  entries: NormalizedLogEntry[];
  received: number;
  skipped: Partial<Record<DatadogSkipReason, number>>;
  pages: number;
  truncated: DatadogSearchResult["truncated"];
  warnings: string[];
}

export function normalizeDatadogEvents(
  events: readonly unknown[],
  mapping: DatadogFieldMapping = {},
  options: NormalizeOptions = {},
): Pick<DatadogPullReport, "entries" | "received" | "skipped"> {
  const entries: NormalizedLogEntry[] = [];
  const skipped: Partial<Record<DatadogSkipReason, number>> = {};
  const skip = (reason: DatadogSkipReason): void => {
    skipped[reason] = (skipped[reason] ?? 0) + 1;
  };
  const seen = new Set<string>();
  for (const event of events) {
    const outcome = mapDatadogEvent(isRecord(event) ? event : undefined, mapping, options);
    if (!outcome.ok) {
      skip(outcome.error);
      continue;
    }
    if (outcome.id !== undefined) {
      if (seen.has(outcome.id)) {
        skip("duplicate");
        continue;
      }
      seen.add(outcome.id);
    }
    entries.push(outcome.value);
  }
  entries.sort((a, b) => a.timestamp - b.timestamp);
  return { entries, received: events.length, skipped };
}

export async function pullDatadogLogs(
  config: DatadogSearchConfig,
  query: DatadogSearchQuery,
  mapping: DatadogFieldMapping = {},
  options: NormalizeOptions = {},
): Promise<Result<DatadogPullReport, DatadogError>> {
  const searched = await searchDatadogLogs(config, query);
  if (!searched.ok) return searched;
  return {
    ok: true,
    value: {
      ...normalizeDatadogEvents(searched.value.events, mapping, options),
      pages: searched.value.pages,
      truncated: searched.value.truncated,
      warnings: searched.value.warnings,
    },
  };
}
