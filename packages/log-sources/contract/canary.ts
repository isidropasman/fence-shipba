import { mapDatadogEvent, searchDatadogLogs } from "../src/datadog";
import type { FetchLike } from "../src/datadog-http";
import { DATADOG_SEARCH_ENDPOINT, DATADOG_SEARCH_FIELDS } from "./datadog-contract";
import { checkShape, formatReport, isBroken } from "./shape";

/** 0 contract holds · 1 contract broken · 2 could not run · 3 unknown fields only · 4 nothing to validate. */
export type CanaryExitCode = 0 | 1 | 2 | 3 | 4;

export interface CanaryOutcome {
  exitCode: CanaryExitCode;
  lines: string[];
}

const DEFAULT_WINDOW_MINUTES = 24 * 60;
const MAX_WINDOW_MINUTES = 30 * 24 * 60;

export async function runDatadogCanary(
  env: Readonly<Record<string, string | undefined>>,
  fetchImpl: FetchLike,
  now: number = Date.now(),
): Promise<CanaryOutcome> {
  const apiKey = env.DD_API_KEY;
  const applicationKey = env.DD_APP_KEY;
  const site = env.DD_SITE || "datadoghq.com";
  const query = env.DD_CANARY_QUERY || "*";
  const lines: string[] = [];
  const finish = (exitCode: CanaryExitCode): CanaryOutcome => ({
    exitCode,
    lines: lines.map((line) =>
      [apiKey, applicationKey].reduce<string>((text, secret) => (secret ? text.split(secret).join("[redacted]") : text), line),
    ),
  });
  if (!apiKey || !applicationKey) {
    lines.push("datadog canary: DD_API_KEY and DD_APP_KEY are required (DD_SITE defaults to datadoghq.com)");
    return finish(2);
  }
  const windowMinutes = env.DD_CANARY_WINDOW_MINUTES ? Number(env.DD_CANARY_WINDOW_MINUTES) : DEFAULT_WINDOW_MINUTES;
  if (!Number.isSafeInteger(windowMinutes) || windowMinutes < 1 || windowMinutes > MAX_WINDOW_MINUTES) {
    lines.push(`datadog canary: DD_CANARY_WINDOW_MINUTES must be an integer between 1 and ${MAX_WINDOW_MINUTES}`);
    return finish(2);
  }

  let recorded: { status: number; text: string } | undefined;
  let requests = 0;
  const recording: FetchLike = async (url, init) => {
    requests += 1;
    const response = await fetchImpl(url, init);
    recorded = { status: response.status, text: await response.clone().text() };
    return response;
  };
  const searched = await searchDatadogLogs(
    { site, apiKey, applicationKey, fetch: recording, pageLimit: 1, maxPages: 1, maxEvents: 1, maxRateLimitRetries: 0 },
    { query, from: now - windowMinutes * 60_000, to: now },
  );

  const endpoint = DATADOG_SEARCH_ENDPOINT.replace("{site}", site);
  if (recorded === undefined) {
    const reason = searched.ok ? "no request was made" : JSON.stringify(searched.error);
    lines.push(`datadog canary: ${endpoint} -> no response (${reason})`);
    return finish(2);
  }
  lines.push(`datadog canary: ${endpoint} -> HTTP ${recorded.status} (${requests} request, limit 1, last ${windowMinutes} min)`);
  if (recorded.status < 200 || recorded.status > 299) {
    lines.push(`COULD NOT RUN: ${searched.ok ? "unexpected status" : JSON.stringify(searched.error)}`);
    return finish(2);
  }
  let body: unknown;
  try {
    body = JSON.parse(recorded.text);
  } catch {
    lines.push("BROKEN: the response body is not JSON");
    return finish(1);
  }

  const report = checkShape(DATADOG_SEARCH_FIELDS, body);
  lines.push(
    searched.ok
      ? `parser: accepted by searchResponseSchema of src/datadog.ts (${searched.value.events.length} event)`
      : `parser: REJECTED by searchResponseSchema of src/datadog.ts (${JSON.stringify(searched.error)})`,
  );
  let invalidEvent = false;
  if (searched.ok) {
    for (const event of searched.value.events) {
      const mapped = mapDatadogEvent(event, {}, { now });
      invalidEvent ||= !mapped.ok && mapped.error === "invalid_event";
      lines.push(
        mapped.ok
          ? "event: accepted by eventSchema and normalized with the default field mapping"
          : mapped.error === "invalid_event"
            ? "event: REJECTED by eventSchema of src/datadog.ts"
            : `event: accepted by eventSchema; not normalized with the default field mapping (${mapped.error}), which depends on the log's own attributes and is not a contract break. Narrow DD_CANARY_QUERY to HTTP access logs to exercise it`,
      );
    }
  }
  lines.push(...formatReport(report));
  if (!searched.ok || invalidEvent || isBroken(report)) {
    lines.push("BROKEN: the response no longer matches what the connector depends on");
    return finish(1);
  }
  if (report.unknown.length > 0) {
    lines.push("UNKNOWN FIELDS: the parser still accepts the response; review them and extend contract/datadog-contract.ts");
    return finish(3);
  }
  if (searched.value.events.length === 0) {
    lines.push("INCONCLUSIVE: the search returned no events, so the event shape was not validated. Widen DD_CANARY_WINDOW_MINUTES or DD_CANARY_QUERY");
    return finish(4);
  }
  lines.push("OK: the response matches the contract");
  return finish(0);
}
