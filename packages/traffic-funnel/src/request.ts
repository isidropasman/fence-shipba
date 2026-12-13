/**
 * Structurally compatible with `NormalizedLogEntry` from `@immune/log-drain/vercel`, which can be passed as is.
 * The extra optional fields are what a richer source (an inline proxy, another log format) can add.
 */
export interface FunnelRequest {
  /** Unix epoch in milliseconds. */
  timestamp: number;
  ip: string;
  method: string;
  /** A query string left in the path is split off, so both shapes are accepted. */
  path: string;
  /** Raw query string, with or without the leading "?". */
  query?: string;
  /** Absent when classifying before the response exists; the ban counter and the 404 rules then do not apply. */
  status?: number;
  userAgent?: string;
  contentType?: string;
  bodySize?: number;
  country?: string;
  /**
   * Request headers with lowercased keys, from a source that captures them (an inline proxy; most edge
   * log drains do not). Absent: headers are unknown and never judged. Behavioral header-anomaly
   * discovery reads this; the funnel's static classification does not.
   */
  headers?: Record<string, string>;
}

export interface SplitTarget {
  path: string;
  query: string;
}

export function splitTarget(request: Pick<FunnelRequest, "path" | "query">): SplitTarget {
  const queryStart = request.path.indexOf("?");
  const path = queryStart === -1 ? request.path : request.path.slice(0, queryStart);
  const inlineQuery = queryStart === -1 ? "" : request.path.slice(queryStart + 1);
  const explicit = request.query ?? "";
  const query = explicit.startsWith("?") ? explicit.slice(1) : explicit;
  return { path: path.length === 0 ? "/" : path, query: query.length > 0 ? query : inlineQuery };
}

export function mediaType(contentType: string | undefined): string | undefined {
  // Not `=== undefined`: a JSON log source hands over null for a missing header.
  if (typeof contentType !== "string") return undefined;
  const separator = contentType.indexOf(";");
  const media = (separator === -1 ? contentType : contentType.slice(0, separator)).trim().toLowerCase();
  return media.length === 0 ? undefined : media.slice(0, 128);
}
