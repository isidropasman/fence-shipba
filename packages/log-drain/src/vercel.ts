import { z } from "zod";
import { parseIp } from "./ip";
import type { Result } from "./result";

export interface NormalizedLogEntry {
  /** Unix epoch in milliseconds, from `proxy.timestamp`. */
  timestamp: number;
  ip: string;
  country?: string;
  asn?: number;
  userAgent?: string;
  method: string;
  /** Without query string. */
  path: string;
  /** Raw query string without the leading "?", when the source delivers one. Absent when the request had none. */
  query?: string;
  status: number;
  /**
   * `proxy.wafAction`: what the Vercel Firewall did with the request (documented examples: log, challenge, deny,
   * bypass, rate_limit; the docs do not call that list closed). Absent when no firewall rule acted, and always
   * absent from sources other than a Vercel drain. Lower-cased as received.
   */
  wafAction?: string;
  /** `proxy.wafRuleId`: the firewall rule that matched, when `wafAction` is set. */
  wafRuleId?: string;
}

export interface DrainParseLimits {
  maxBatchBytes: number;
  maxLineBytes: number;
  maxEntries: number;
}

export const DEFAULT_DRAIN_PARSE_LIMITS: DrainParseLimits = {
  maxBatchBytes: 8 * 1024 * 1024,
  // Vercel truncates `message` at 256 KB, so a legitimate record stays under this.
  maxLineBytes: 512 * 1024,
  maxEntries: 20_000,
};

export type DrainParseError =
  | { code: "batch_too_large"; bytes: number; limit: number }
  | { code: "invalid_json_array" };

export interface DrainParseReport {
  format: "ndjson" | "json-array";
  entries: NormalizedLogEntry[];
  received: number;
  skipped: {
    invalid: number;
    oversizedLine: number;
    overEntryLimit: number;
    nonRequest: number;
    missingClientIp: number;
    incomplete: number;
    duplicate: number;
  };
}

const MAX_USER_AGENT_LENGTH = 512;
const MAX_PATH_LENGTH = 2048;
const MAX_QUERY_LENGTH = 2048;

const proxySchema = z.object({
  timestamp: z.number().finite().positive(),
  method: z.string().min(1).max(32),
  host: z.string(),
  path: z.string().optional(),
  // Documented as an array of strings; a bare string is accepted so a format drift does not drop every record.
  userAgent: z.union([z.array(z.string()), z.string()]).optional(),
  statusCode: z.number().int().optional(),
  clientIp: z.string().optional(),
  vercelId: z.string().optional(),
  wafAction: z.string().max(64).optional(),
  wafRuleId: z.string().max(128).optional(),
});

const vercelLogSchema = z.object({
  source: z.string(),
  timestamp: z.number().finite().positive(),
  path: z.string().optional(),
  statusCode: z.number().int().optional(),
  requestId: z.string().optional(),
  proxy: proxySchema.optional(),
});

type Outcome =
  | { kind: "entry"; entry: NormalizedLogEntry; requestKey: string | undefined }
  | { kind: "invalid" | "nonRequest" | "missingClientIp" | "incomplete" };

function normalize(record: unknown): Outcome {
  const parsed = vercelLogSchema.safeParse(record);
  if (!parsed.success) return { kind: "invalid" };
  const log = parsed.data;
  if (log.proxy === undefined) return { kind: "nonRequest" };
  const proxy = log.proxy;
  if (proxy.clientIp === undefined || proxy.clientIp.length === 0) return { kind: "missingClientIp" };
  if (parseIp(proxy.clientIp) === undefined) return { kind: "invalid" };
  const rawPath = proxy.path ?? log.path;
  const status = proxy.statusCode ?? log.statusCode;
  if (rawPath === undefined || status === undefined) return { kind: "incomplete" };
  const queryStart = rawPath.indexOf("?");
  const path = (queryStart === -1 ? rawPath : rawPath.slice(0, queryStart)).slice(0, MAX_PATH_LENGTH);
  const rawUserAgent = typeof proxy.userAgent === "string" ? proxy.userAgent : proxy.userAgent?.[0];
  const entry: NormalizedLogEntry = {
    timestamp: proxy.timestamp,
    ip: proxy.clientIp,
    method: proxy.method.toUpperCase(),
    path: path.length === 0 ? "/" : path,
    status,
  };
  // Vercel documents `proxy.path` as the request path with its query parameters.
  const query = queryStart === -1 ? "" : rawPath.slice(queryStart + 1, queryStart + 1 + MAX_QUERY_LENGTH);
  if (query.length > 0) entry.query = query;
  if (rawUserAgent !== undefined) entry.userAgent = rawUserAgent.slice(0, MAX_USER_AGENT_LENGTH);
  if (proxy.wafAction !== undefined && proxy.wafAction.length > 0) entry.wafAction = proxy.wafAction.toLowerCase();
  if (proxy.wafRuleId !== undefined && proxy.wafRuleId.length > 0) entry.wafRuleId = proxy.wafRuleId;
  return { kind: "entry", entry, requestKey: log.requestId ?? proxy.vercelId };
}

function tryParseJson(text: string): Result<unknown, "invalid_json"> {
  try {
    return { ok: true, value: JSON.parse(text) as unknown };
  } catch {
    return { ok: false, error: "invalid_json" };
  }
}

export function parseVercelLogDrain(
  rawBody: string,
  limits: DrainParseLimits = DEFAULT_DRAIN_PARSE_LIMITS,
): Result<DrainParseReport, DrainParseError> {
  const bytes = Buffer.byteLength(rawBody, "utf8");
  if (bytes > limits.maxBatchBytes) {
    return { ok: false, error: { code: "batch_too_large", bytes, limit: limits.maxBatchBytes } };
  }
  const report: DrainParseReport = {
    format: "ndjson",
    entries: [],
    received: 0,
    skipped: {
      invalid: 0,
      oversizedLine: 0,
      overEntryLimit: 0,
      nonRequest: 0,
      missingClientIp: 0,
      incomplete: 0,
      duplicate: 0,
    },
  };
  // A function that logs several lines emits one record per line for the same request; counting each
  // would inflate that origin's volume.
  const seenRequests = new Set<string>();
  const accept = (record: unknown): void => {
    const outcome = normalize(record);
    if (outcome.kind !== "entry") {
      report.skipped[outcome.kind] += 1;
      return;
    }
    if (outcome.requestKey !== undefined) {
      if (seenRequests.has(outcome.requestKey)) {
        report.skipped.duplicate += 1;
        return;
      }
      seenRequests.add(outcome.requestKey);
    }
    report.entries.push(outcome.entry);
  };

  if (rawBody.trimStart().startsWith("[")) {
    const parsed = tryParseJson(rawBody);
    if (!parsed.ok || !Array.isArray(parsed.value))
      return { ok: false, error: { code: "invalid_json_array" } };
    report.format = "json-array";
    const records: unknown[] = parsed.value;
    report.received = records.length;
    report.skipped.overEntryLimit = Math.max(0, records.length - limits.maxEntries);
    for (const record of records.slice(0, limits.maxEntries)) accept(record);
    return { ok: true, value: report };
  }

  for (const rawLine of rawBody.split("\n")) {
    const line = rawLine.trim();
    if (line.length === 0) continue;
    report.received += 1;
    if (report.received > limits.maxEntries) {
      report.skipped.overEntryLimit += 1;
      continue;
    }
    if (Buffer.byteLength(line, "utf8") > limits.maxLineBytes) {
      report.skipped.oversizedLine += 1;
      continue;
    }
    const parsed = tryParseJson(line);
    if (!parsed.ok) {
      report.skipped.invalid += 1;
      continue;
    }
    accept(parsed.value);
  }
  return { ok: true, value: report };
}
