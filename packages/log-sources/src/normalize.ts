import { parseIp } from "@immune/log-drain/ip";
import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import type { TimestampFormat } from "./fields";

export interface RawFields {
  timestamp: unknown;
  ip: unknown;
  method: unknown;
  path: unknown;
  status: unknown;
  userAgent?: unknown;
  country?: unknown;
  asn?: unknown;
}

export interface NormalizeOptions {
  /** Epoch ms used as "now" for the plausibility check. Defaults to the wall clock. */
  now?: number;
  maxPastMs?: number;
  maxFutureMs?: number;
}

export const DEFAULT_MAX_PAST_MS = 400 * 24 * 60 * 60 * 1000;
export const DEFAULT_MAX_FUTURE_MS = 24 * 60 * 60 * 1000;

export const KNOWN_METHODS: ReadonlySet<string> = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
  "CONNECT",
  "TRACE",
]);

export const NORMALIZE_SKIP_REASONS = [
  "missing_timestamp",
  "invalid_timestamp",
  "timestamp_out_of_range",
  "missing_ip",
  "invalid_ip",
  "missing_method",
  "invalid_method",
  "missing_path",
  "invalid_path",
  "missing_status",
  "invalid_status",
] as const;
export type NormalizeSkipReason = (typeof NORMALIZE_SKIP_REASONS)[number];

export type NormalizeOutcome =
  | { ok: true; value: NormalizedLogEntry }
  | { ok: false; error: NormalizeSkipReason };

const MAX_USER_AGENT_LENGTH = 512;
const MAX_PATH_LENGTH = 2048;
const MAX_RAW_PATH_LENGTH = 16 * 1024;
const MAX_ASN = 4_294_967_295;
const DIGITS = /^\d{1,16}$/;
const ISO_8601 = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:?\d{2})$/;
const ALPHA_2 = /^[A-Za-z]{2}$/;
const ABSOLUTE_HTTP_URL = /^https?:\/\//i;

function isMissing(value: unknown): boolean {
  return value === undefined || value === null || value === "";
}

function toInteger(value: unknown): number | undefined {
  if (typeof value === "number") return Number.isSafeInteger(value) ? value : undefined;
  if (typeof value === "string" && DIGITS.test(value.trim())) return Number(value.trim());
  return undefined;
}

export function parseTimestamp(value: unknown, format: TimestampFormat): number | undefined {
  if (format === "iso8601") {
    if (typeof value !== "string" || !ISO_8601.test(value.trim())) return undefined;
    const parsed = Date.parse(value.trim().replace(" ", "T"));
    return Number.isFinite(parsed) ? parsed : undefined;
  }
  const numeric =
    typeof value === "number"
      ? value
      : typeof value === "string" && /^\d{1,16}(\.\d{1,9})?$/.test(value.trim())
        ? Number(value.trim())
        : Number.NaN;
  if (!Number.isFinite(numeric) || numeric <= 0) return undefined;
  return Math.trunc(format === "epoch-seconds" ? numeric * 1000 : numeric);
}

/** Accepts a request path (query string and fragment dropped) or an absolute http(s) URL. */
export function extractPath(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > MAX_RAW_PATH_LENGTH) return undefined;
  let candidate = value.trim();
  if (ABSOLUTE_HTTP_URL.test(candidate)) {
    try {
      candidate = new URL(candidate).pathname;
    } catch {
      return undefined;
    }
  }
  if (!candidate.startsWith("/")) return undefined;
  const cut = candidate.search(/[?#]/);
  return (cut === -1 ? candidate : candidate.slice(0, cut)).slice(0, MAX_PATH_LENGTH);
}

export function normalizeFields(
  raw: RawFields,
  timestampFormat: TimestampFormat,
  options: NormalizeOptions = {},
): NormalizeOutcome {
  if (isMissing(raw.timestamp)) return { ok: false, error: "missing_timestamp" };
  const timestamp = parseTimestamp(raw.timestamp, timestampFormat);
  if (timestamp === undefined) return { ok: false, error: "invalid_timestamp" };
  const now = options.now ?? Date.now();
  if (
    timestamp < now - (options.maxPastMs ?? DEFAULT_MAX_PAST_MS) ||
    timestamp > now + (options.maxFutureMs ?? DEFAULT_MAX_FUTURE_MS)
  ) {
    return { ok: false, error: "timestamp_out_of_range" };
  }

  if (isMissing(raw.ip)) return { ok: false, error: "missing_ip" };
  const ip = typeof raw.ip === "string" ? raw.ip.trim() : "";
  if (parseIp(ip) === undefined) return { ok: false, error: "invalid_ip" };

  if (isMissing(raw.method)) return { ok: false, error: "missing_method" };
  const method = typeof raw.method === "string" ? raw.method.trim().toUpperCase() : "";
  if (!KNOWN_METHODS.has(method)) return { ok: false, error: "invalid_method" };

  if (isMissing(raw.path)) return { ok: false, error: "missing_path" };
  const path = extractPath(raw.path);
  if (path === undefined) return { ok: false, error: "invalid_path" };

  if (isMissing(raw.status)) return { ok: false, error: "missing_status" };
  const status = toInteger(raw.status);
  if (status === undefined || status < 100 || status > 599) return { ok: false, error: "invalid_status" };

  const entry: NormalizedLogEntry = { timestamp, ip, method, path, status };
  if (typeof raw.userAgent === "string" && raw.userAgent.length > 0) {
    entry.userAgent = raw.userAgent.slice(0, MAX_USER_AGENT_LENGTH);
  }
  // Optional enrichment: a malformed value is dropped, it does not cost the entry.
  if (typeof raw.country === "string" && ALPHA_2.test(raw.country.trim())) {
    entry.country = raw.country.trim().toUpperCase();
  }
  const asn = toInteger(raw.asn);
  if (asn !== undefined && asn >= 1 && asn <= MAX_ASN) entry.asn = asn;
  return { ok: true, value: entry };
}
