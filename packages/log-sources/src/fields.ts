import { z } from "zod";

export const TIMESTAMP_FORMATS = ["iso8601", "epoch-ms", "epoch-seconds"] as const;
export type TimestampFormat = (typeof TIMESTAMP_FORMATS)[number];

const MAX_PATH_SEGMENTS = 12;

const fieldPath = z
  .string()
  .min(1)
  .max(200)
  .refine((path) => {
    const segments = path.split(".");
    return segments.length <= MAX_PATH_SEGMENTS && segments.every((segment) => segment.length > 0);
  }, "must be dot-separated, non-empty segments");

/** One path, or several tried in order: the first one that resolves to a value wins. */
const fieldPaths = z.union([fieldPath, z.array(fieldPath).min(1).max(8)]);

export const fieldMappingSchema = z
  .object({
    timestamp: fieldPaths,
    timestampFormat: z.enum(TIMESTAMP_FORMATS),
    ip: fieldPaths,
    method: fieldPaths,
    /** May resolve to a path (with or without query string) or to an absolute http(s) URL. */
    path: fieldPaths,
    status: fieldPaths,
    userAgent: fieldPaths.optional(),
    country: fieldPaths.optional(),
    asn: fieldPaths.optional(),
  })
  .strict();

export type FieldPaths = z.infer<typeof fieldPaths>;
export type FieldMapping = z.infer<typeof fieldMappingSchema>;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readSegments(value: unknown, segments: readonly string[]): unknown {
  if (segments.length === 0) return value;
  if (!isRecord(value)) return undefined;
  // Longest key first: a source may flatten the whole path ("http.method") or any prefix of it
  // ("http.url_details" holding { path }), and a flattened key is more specific than a nested walk.
  for (let take = segments.length; take >= 1; take--) {
    const key = segments.slice(0, take).join(".");
    // Own properties only: paths come from configuration and must not reach the prototype chain.
    if (!Object.hasOwn(value, key)) continue;
    const found = readSegments(value[key], segments.slice(take));
    if (found !== undefined && found !== null) return found;
  }
  return undefined;
}

export function readPath(record: unknown, path: string): unknown {
  return readSegments(record, path.split("."));
}

export function readFirst(record: unknown, paths: FieldPaths | undefined): unknown {
  if (paths === undefined) return undefined;
  for (const path of typeof paths === "string" ? [paths] : paths) {
    const found = readPath(record, path);
    if (found !== undefined && found !== null && found !== "") return found;
  }
  return undefined;
}
