import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import { type FieldMapping, type FieldPaths, isRecord, readFirst } from "./fields";
import { type NormalizeOptions, type NormalizeSkipReason, normalizeFields } from "./normalize";
import type { Result } from "./result";

export interface GenericParseLimits {
  maxBatchBytes: number;
  maxLineBytes: number;
  maxEntries: number;
}

export const DEFAULT_GENERIC_PARSE_LIMITS: GenericParseLimits = {
  maxBatchBytes: 8 * 1024 * 1024,
  maxLineBytes: 64 * 1024,
  maxEntries: 20_000,
};

export type GenericParseError =
  | { code: "batch_too_large"; bytes: number; limit: number }
  | { code: "invalid_json_array" };

export type GenericSkipReason =
  | NormalizeSkipReason
  | "invalid_json"
  | "not_an_object"
  | "oversized_line"
  | "over_entry_limit"
  | "duplicate";

export interface GenericParseReport {
  format: "ndjson" | "json-array";
  /** In input order. Sort by timestamp before feeding the detector. */
  entries: NormalizedLogEntry[];
  received: number;
  skipped: Partial<Record<GenericSkipReason, number>>;
}

export function mapGenericRecord(
  record: unknown,
  mapping: FieldMapping,
  options: NormalizeOptions = {},
): Result<NormalizedLogEntry, GenericSkipReason> {
  if (!isRecord(record)) return { ok: false, error: "not_an_object" };
  return normalizeFields(
    {
      timestamp: readFirst(record, mapping.timestamp),
      ip: readFirst(record, mapping.ip),
      method: readFirst(record, mapping.method),
      path: readFirst(record, mapping.path),
      status: readFirst(record, mapping.status),
      userAgent: readFirst(record, mapping.userAgent),
      country: readFirst(record, mapping.country),
      asn: readFirst(record, mapping.asn),
    },
    mapping.timestampFormat,
    options,
  );
}

function tryParseJson(text: string): Result<unknown, "invalid_json"> {
  try {
    return { ok: true, value: JSON.parse(text) as unknown };
  } catch {
    return { ok: false, error: "invalid_json" };
  }
}

export interface GenericParseOptions {
  limits?: GenericParseLimits;
  normalize?: NormalizeOptions;
  /** Records after the first one carrying the same value here are dropped. Records without the field are all kept. */
  dedupeBy?: FieldPaths;
}

/**
 * `mapping` is trusted here; validate it with `fieldMappingSchema` where it enters the system.
 * A function picks the mapping per record, for a source whose records are not all encoded alike.
 */
export function parseGenericLogs(
  rawBody: string,
  mapping: FieldMapping | ((record: unknown) => FieldMapping),
  options: GenericParseOptions = {},
): Result<GenericParseReport, GenericParseError> {
  const limits = options.limits ?? DEFAULT_GENERIC_PARSE_LIMITS;
  const bytes = Buffer.byteLength(rawBody, "utf8");
  if (bytes > limits.maxBatchBytes) {
    return { ok: false, error: { code: "batch_too_large", bytes, limit: limits.maxBatchBytes } };
  }
  const report: GenericParseReport = { format: "ndjson", entries: [], received: 0, skipped: {} };
  const skip = (reason: GenericSkipReason, count = 1): void => {
    if (count > 0) report.skipped[reason] = (report.skipped[reason] ?? 0) + count;
  };
  const seen = new Set<string>();
  const accept = (record: unknown): void => {
    const outcome = mapGenericRecord(
      record,
      typeof mapping === "function" ? mapping(record) : mapping,
      options.normalize,
    );
    if (!outcome.ok) {
      skip(outcome.error);
      return;
    }
    const key = readFirst(record, options.dedupeBy);
    if (typeof key === "string" || typeof key === "number") {
      if (seen.has(String(key))) {
        skip("duplicate");
        return;
      }
      seen.add(String(key));
    }
    report.entries.push(outcome.value);
  };

  if (rawBody.trimStart().startsWith("[")) {
    const parsed = tryParseJson(rawBody);
    if (!parsed.ok || !Array.isArray(parsed.value))
      return { ok: false, error: { code: "invalid_json_array" } };
    const records: unknown[] = parsed.value;
    report.format = "json-array";
    report.received = records.length;
    skip("over_entry_limit", records.length - limits.maxEntries);
    for (const record of records.slice(0, limits.maxEntries)) {
      // The per-record cap of NDJSON has no line to measure here, so the serialized record stands in for it.
      if (Buffer.byteLength(JSON.stringify(record) ?? "", "utf8") > limits.maxLineBytes)
        skip("oversized_line");
      else accept(record);
    }
    return { ok: true, value: report };
  }

  for (const rawLine of rawBody.split("\n")) {
    const line = rawLine.trim();
    if (line.length === 0) continue;
    report.received += 1;
    if (report.received > limits.maxEntries) {
      skip("over_entry_limit");
      continue;
    }
    if (Buffer.byteLength(line, "utf8") > limits.maxLineBytes) {
      skip("oversized_line");
      continue;
    }
    const parsed = tryParseJson(line);
    if (!parsed.ok) skip("invalid_json");
    else accept(parsed.value);
  }
  return { ok: true, value: report };
}
