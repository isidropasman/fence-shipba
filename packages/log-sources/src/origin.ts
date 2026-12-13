import type { FieldMapping } from "./fields";
import {
  DEFAULT_GENERIC_PARSE_LIMITS,
  type GenericParseError,
  type GenericParseLimits,
  type GenericParseReport,
  parseGenericLogs,
} from "./generic";
import type { NormalizeOptions } from "./normalize";
import type { Result } from "./result";

/** The access log an application pushes about its own requests. `query` and any other field are accepted and not read. */
export const ORIGIN_ACCESS_LOG_MAPPING: FieldMapping = {
  timestamp: "ts",
  timestampFormat: "epoch-ms",
  ip: "ip",
  method: "method",
  path: "path",
  status: "status",
  userAgent: "userAgent",
  country: "country",
  asn: "asn",
};

const ISO_MAPPING: FieldMapping = { ...ORIGIN_ACCESS_LOG_MAPPING, timestampFormat: "iso8601" };
const EPOCH = /^\s*\d+(\.\d+)?\s*$/;

function mappingFor(record: unknown): FieldMapping {
  const ts: unknown =
    typeof record === "object" && record !== null && "ts" in record ? record.ts : undefined;
  return typeof ts === "string" && !EPOCH.test(ts) ? ISO_MAPPING : ORIGIN_ACCESS_LOG_MAPPING;
}

export function parseOriginAccessLog(
  rawBody: string,
  limits: GenericParseLimits = DEFAULT_GENERIC_PARSE_LIMITS,
  normalize?: NormalizeOptions,
): Result<GenericParseReport, GenericParseError> {
  return parseGenericLogs(rawBody, mappingFor, { limits, normalize, dedupeBy: "requestId" });
}
