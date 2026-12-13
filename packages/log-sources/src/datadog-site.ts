import type { Result } from "./result";

/** Closed list: the site becomes part of the request host, so it is never free input. */
export const DATADOG_SITES = [
  "datadoghq.com",
  "datadoghq.eu",
  "us3.datadoghq.com",
  "us5.datadoghq.com",
  "ap1.datadoghq.com",
] as const;

export type DatadogSite = (typeof DATADOG_SITES)[number];

export function parseDatadogSite(input: string): Result<DatadogSite, { code: "invalid_site" }> {
  const site = DATADOG_SITES.find((known) => known === input.trim().toLowerCase());
  return site === undefined ? { ok: false, error: { code: "invalid_site" } } : { ok: true, value: site };
}

export function datadogSearchUrl(site: DatadogSite): string {
  return `https://api.${site}/api/v2/logs/events/search`;
}

export function datadogIntakeUrl(site: DatadogSite): string {
  return `https://http-intake.logs.${site}/api/v2/logs`;
}
