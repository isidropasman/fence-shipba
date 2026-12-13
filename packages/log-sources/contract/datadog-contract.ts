import { type DatadogSkipReason, mapDatadogEvent, searchDatadogLogs } from "../src/datadog";
import type { FetchLike } from "../src/datadog-http";
import type { FieldSpec } from "./shape";

export const DATADOG_SEARCH_ENDPOINT = "POST https://api.{site}/api/v2/logs/events/search";
export const DATADOG_SEARCH_DOC = "https://docs.datadoghq.com/api/latest/logs/#search-logs-post";
export const DATADOG_INTAKE_ENDPOINT = "POST https://http-intake.logs.{site}/api/v2/logs";
export const DATADOG_INTAKE_DOC = "https://docs.datadoghq.com/api/latest/logs/#send-logs";

/**
 * `searchResponseSchema` and `eventSchema` of `src/datadog.ts`. A field is `required` here when an event
 * without it cannot become a log entry, even where the schema itself would let it through.
 */
export const DATADOG_SEARCH_FIELDS: readonly FieldSpec[] = [
  { path: "data", kinds: ["array"], use: "optional", purpose: "the events of the page; absent means none" },
  { path: "data[].id", kinds: ["string"], use: "optional", purpose: "drops duplicates across pages" },
  { path: "data[].attributes", kinds: ["object"], use: "required", purpose: "holder of the timestamp and the log attributes" },
  {
    path: "data[].attributes.timestamp",
    kinds: ["string", "number"],
    use: "required",
    purpose: "time of the entry (ISO 8601, or epoch ms) unless the mapping names another attribute",
  },
  {
    path: "data[].attributes.attributes",
    kinds: ["object"],
    use: "required",
    purpose: "the log's own attributes: ip, method, path, status, user agent, country and ASN are read from here through the field mapping",
    opaque: true,
  },
  { path: "data[].type", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "data[].attributes.host", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "data[].attributes.message", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "data[].attributes.service", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "data[].attributes.source", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "data[].attributes.status", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "data[].attributes.tags", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
  { path: "meta", kinds: ["object"], use: "optional", purpose: "pagination and warnings" },
  { path: "meta.page", kinds: ["object"], use: "optional", purpose: "pagination" },
  { path: "meta.page.after", kinds: ["string"], use: "optional", purpose: "cursor of the next page; absent ends the search" },
  { path: "meta.status", kinds: ["string"], use: "optional", purpose: '"timeout" is reported as partial results' },
  { path: "meta.warnings", kinds: ["array"], use: "optional", purpose: "surfaced to the operator" },
  { path: "meta.warnings[].code", kinds: ["string"], use: "optional", purpose: "part of the warning text" },
  { path: "meta.warnings[].title", kinds: ["string"], use: "optional", purpose: "part of the warning text" },
  { path: "meta.warnings[].detail", kinds: ["string"], use: "optional", purpose: "part of the warning text" },
  { path: "meta.elapsed", kinds: ["number"], use: "known", purpose: "not read" },
  { path: "meta.request_id", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "links", kinds: ["object"], use: "known", purpose: "not read: pagination follows meta.page.after", opaque: true },
];

const CONTRACT_KEY = "contract";

export type SearchParseOutcome =
  | { ok: true; events: number; skipped: Partial<Record<DatadogSkipReason, number>>; warnings: string[] }
  | { ok: false; error: string };

/**
 * Runs the body through the real `searchResponseSchema` (one page of `searchDatadogLogs`) and every event
 * through the real `eventSchema` with the default field mapping.
 */
export async function parseDatadogSearchResponse(body: unknown, now: number): Promise<SearchParseOutcome> {
  const replay: FetchLike = async () =>
    new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  const searched = await searchDatadogLogs(
    { site: "datadoghq.com", apiKey: CONTRACT_KEY, applicationKey: CONTRACT_KEY, fetch: replay, maxPages: 1 },
    { query: "*", from: now - 60_000, to: now },
  );
  if (!searched.ok) {
    return { ok: false, error: "detail" in searched.error ? `${searched.error.code}: ${searched.error.detail}` : searched.error.code };
  }
  const skipped: Partial<Record<DatadogSkipReason, number>> = {};
  for (const event of searched.value.events) {
    const mapped = mapDatadogEvent(event, {}, { now });
    if (!mapped.ok) skipped[mapped.error] = (skipped[mapped.error] ?? 0) + 1;
  }
  return { ok: true, events: searched.value.events.length, skipped, warnings: searched.value.warnings };
}

export const isFullyAccepted = (outcome: SearchParseOutcome): boolean =>
  outcome.ok && Object.keys(outcome.skipped).length === 0;
