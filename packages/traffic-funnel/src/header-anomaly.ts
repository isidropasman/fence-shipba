import type { FunnelRequest } from "./request";
import type { Result } from "./result";

export interface HeaderAnomalyFinding {
  /** Lowercased header name. */
  header: string;
  requestsWithHeader: number;
  distinctIpsWithHeader: number;
  /** 0..1: fraction of distinct client IPs that never send this header. */
  novelty: number;
  /** 0..1: share of this header's requests that come from its single busiest IP. */
  concentration: number;
  /** Median body size with the header over the median overall; null when no body size is known on either side. */
  bodyRatio: number | null;
  /** Median body size, in bytes, of the requests carrying this header; null when no body size is known for them. */
  medianBodyBytes: number | null;
  /** Share of the header's requests answered with a 5xx; null when none of them carries a status. */
  errorRate: number | null;
  /** 0..1, see `scoreConfidence`. */
  confidence: number;
  why: string;
  proposedRule: {
    id: string;
    category: "anomalous-header";
    action: "flag" | "block";
    description: string;
    when: { header: string; present: true };
    /** A discovered rule is a candidate: it starts in shadow and is never enforced from here. */
    bornShadow: true;
  };
}

export type HeaderAnomalyResult = Result<
  { findings: HeaderAnomalyFinding[]; totalRequests: number; distinctIps: number },
  "no_headers" | "insufficient_data"
>;

export interface HeaderAnomalyOptions {
  /** Fewer requests with known headers than this: `insufficient_data`. Default 50. */
  minRequests?: number;
  /** A header is a finding when at least this fraction of clients never sends it. Default 0.98. */
  minNovelty?: number;
  /** The proposed action is "block" at or above this confidence, "flag" below. Default 0.9. */
  blockConfidence?: number;
  /** Ignored on top of `STANDARD_REQUEST_HEADERS`. */
  ignoreHeaders?: readonly string[];
}

/** Headers any browser, HTTP client or proxy sends; rare ones here (`range`, `dnt`) are still not evidence. */
export const STANDARD_REQUEST_HEADERS: readonly string[] = [
  "accept",
  "accept-charset",
  "accept-encoding",
  "accept-language",
  "access-control-request-headers",
  "access-control-request-method",
  "authorization",
  "cache-control",
  "connection",
  "content-encoding",
  "content-length",
  "content-type",
  "cookie",
  "date",
  "dnt",
  "expect",
  "forwarded",
  "from",
  "host",
  "if-match",
  "if-modified-since",
  "if-none-match",
  "if-range",
  "if-unmodified-since",
  "keep-alive",
  "origin",
  "pragma",
  "priority",
  "range",
  "referer",
  "te",
  "traceparent",
  "tracestate",
  "transfer-encoding",
  "true-client-ip",
  "upgrade",
  "upgrade-insecure-requests",
  "user-agent",
  "via",
  "x-real-ip",
  "x-request-id",
  "x-requested-with",
];

/** Families whose members vary by browser version or edge provider, so no finite list covers them. */
const STANDARD_HEADER_PREFIXES: readonly string[] = ["sec-", "x-forwarded-", "cf-", "x-vercel-"];

const DEFAULT_MIN_REQUESTS = 50;
const DEFAULT_MIN_NOVELTY = 0.98;
const DEFAULT_BLOCK_CONFIDENCE = 0.9;

const BASE_WEIGHT = 0.25;
const CONCENTRATION_WEIGHT = 0.25;
const BODY_WEIGHT = 0.3;
const ERROR_WEIGHT = 0.2;
/** A median body this many times the overall median counts as fully oversized. */
const BODY_RATIO_SATURATION = 4;

interface HeaderTally {
  requests: number;
  requestsByIp: Map<string, number>;
  bodySizes: number[];
  withStatus: number;
  serverErrors: number;
}

function clamp01(value: number): number {
  return Math.min(1, Math.max(0, value));
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  const upper = sorted[middle] ?? 0;
  return sorted.length % 2 === 1 ? upper : ((sorted[middle - 1] ?? upper) + upper) / 2;
}

/**
 * novelty × (0.25 + 0.25·concentration + 0.30·bodyExcess + 0.20·errorRate), clamped to 0..1.
 * bodyExcess is 0 at a body ratio of 1 or less and reaches 1 at `BODY_RATIO_SATURATION`. An unknown signal
 * (null) adds nothing: missing data is not evidence. Each term is non-decreasing in its input, so more
 * evidence never lowers the score, and only a header that is concentrated, rides oversized bodies and breaks
 * the application gets near 1.
 */
function scoreConfidence(
  novelty: number,
  concentration: number,
  bodyRatio: number | null,
  errorRate: number | null,
): number {
  const bodyExcess = bodyRatio === null ? 0 : clamp01((bodyRatio - 1) / (BODY_RATIO_SATURATION - 1));
  const evidence =
    BASE_WEIGHT +
    CONCENTRATION_WEIGHT * clamp01(concentration) +
    BODY_WEIGHT * bodyExcess +
    ERROR_WEIGHT * clamp01(errorRate ?? 0);
  return clamp01(novelty * evidence);
}

function percent(share: number): string {
  return `${Math.round(share * 100)}%`;
}

function humanBytes(bytes: number): string {
  if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(1)} MB`;
  if (bytes >= 1_000) return `${(bytes / 1_000).toFixed(1)} KB`;
  return `${Math.round(bytes)} B`;
}

function explain(
  finding: Pick<
    HeaderAnomalyFinding,
    "requestsWithHeader" | "distinctIpsWithHeader" | "concentration" | "medianBodyBytes" | "errorRate"
  >,
  distinctIps: number,
): string {
  const parts = [
    `Sent by ${finding.distinctIpsWithHeader} of ${distinctIps} client IPs in ${finding.requestsWithHeader} requests`,
    `${percent(finding.concentration)} of them from one IP`,
  ];
  if (finding.medianBodyBytes !== null) parts.push(`median body ${humanBytes(finding.medianBodyBytes)}`);
  if (finding.errorRate !== null) parts.push(`${percent(finding.errorRate)} answered with a server error`);
  return `${parts.join("; ")}.`;
}

/**
 * Finds request headers that the application's clients essentially never send, from traffic alone: no
 * advisory, CVE or signature is consulted. Requests without `headers` are skipped, because an unknown header
 * set would count as "does not send it" and inflate every novelty.
 */
export function discoverHeaderAnomalies(
  requests: readonly FunnelRequest[],
  options: HeaderAnomalyOptions = {},
): HeaderAnomalyResult {
  const minRequests = options.minRequests ?? DEFAULT_MIN_REQUESTS;
  const minNovelty = options.minNovelty ?? DEFAULT_MIN_NOVELTY;
  const blockConfidence = options.blockConfidence ?? DEFAULT_BLOCK_CONFIDENCE;
  const ignored = new Set(STANDARD_REQUEST_HEADERS);
  for (const name of options.ignoreHeaders ?? []) ignored.add(name.toLowerCase());

  const ips = new Set<string>();
  const allBodySizes: number[] = [];
  const tallies = new Map<string, HeaderTally>();
  let observed = 0;

  for (const request of requests) {
    if (request.headers === undefined) continue;
    observed += 1;
    ips.add(request.ip);
    if (request.bodySize !== undefined) allBodySizes.push(request.bodySize);
    for (const header of Object.keys(request.headers)) {
      if (ignored.has(header) || STANDARD_HEADER_PREFIXES.some((prefix) => header.startsWith(prefix)))
        continue;
      let tally = tallies.get(header);
      if (tally === undefined) {
        tally = { requests: 0, requestsByIp: new Map(), bodySizes: [], withStatus: 0, serverErrors: 0 };
        tallies.set(header, tally);
      }
      tally.requests += 1;
      tally.requestsByIp.set(request.ip, (tally.requestsByIp.get(request.ip) ?? 0) + 1);
      if (request.bodySize !== undefined) tally.bodySizes.push(request.bodySize);
      if (request.status !== undefined) {
        tally.withStatus += 1;
        if (request.status >= 500) tally.serverErrors += 1;
      }
    }
  }

  if (observed === 0) return { ok: false, error: "no_headers" };
  if (observed < minRequests) return { ok: false, error: "insufficient_data" };

  const distinctIps = ips.size;
  const overallMedianBody = median(allBodySizes);
  const findings: HeaderAnomalyFinding[] = [];

  for (const [header, tally] of tallies) {
    const distinctIpsWithHeader = tally.requestsByIp.size;
    const novelty = 1 - distinctIpsWithHeader / distinctIps;
    if (novelty < minNovelty) continue;

    let busiest = 0;
    for (const count of tally.requestsByIp.values()) busiest = Math.max(busiest, count);
    const concentration = busiest / tally.requests;
    const headerMedianBody = median(tally.bodySizes);
    // Both medians are floored at one byte: most traffic is bodyless GETs, and a zero overall median would
    // otherwise drop the signal exactly when an oversized body stands out the most.
    const bodyRatio =
      overallMedianBody === null || headerMedianBody === null
        ? null
        : Math.max(headerMedianBody, 1) / Math.max(overallMedianBody, 1);
    const errorRate = tally.withStatus === 0 ? null : tally.serverErrors / tally.withStatus;
    const confidence = scoreConfidence(novelty, concentration, bodyRatio, errorRate);
    const measured = {
      requestsWithHeader: tally.requests,
      distinctIpsWithHeader,
      concentration,
      bodyRatio,
      medianBodyBytes: headerMedianBody,
      errorRate,
    };

    findings.push({
      header,
      ...measured,
      novelty,
      confidence,
      why: explain(measured, distinctIps),
      proposedRule: {
        id: `anomaly.header:${header}`,
        category: "anomalous-header",
        action: confidence >= blockConfidence ? "block" : "flag",
        description: `Request header "${header}" that almost no client of this application sends`,
        when: { header, present: true },
        bornShadow: true,
      },
    });
  }

  findings.sort((a, b) => b.confidence - a.confidence || a.header.localeCompare(b.header));
  return { ok: true, value: { findings, totalRequests: observed, distinctIps } };
}
