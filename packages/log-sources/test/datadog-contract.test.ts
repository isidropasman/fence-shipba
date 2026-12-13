import { readFileSync } from "node:fs";
import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import { describe, expect, it } from "vitest";
import { runDatadogCanary } from "../contract/canary";
import { DATADOG_SEARCH_FIELDS, isFullyAccepted, parseDatadogSearchResponse } from "../contract/datadog-contract";
import { checkShape, deleteAt, formatReport, isBroken, setAt } from "../contract/shape";
import { normalizeDatadogEvents } from "../src/datadog";
import { labSeedDatadogLogs } from "../src/datadog-intake";
import { API_KEY, APP_KEY, fakeFetch, json } from "./fake-datadog";

const raw = (name: string): string => readFileSync(new URL(`../contract/fixtures/${name}.json`, import.meta.url), "utf8");
const fixture = (name: string): unknown => JSON.parse(raw(name));

const typical = fixture("search.typical");
const NOW = Date.UTC(2026, 10, 1, 12, 5, 0);

describe("Datadog Logs Search v2 response contract", () => {
  it("accepts the documented response, follows its cursor and normalizes the event", async () => {
    expect(await parseDatadogSearchResponse(typical, NOW)).toEqual({
      ok: true,
      events: 1,
      skipped: {},
      warnings: [
        "unknown_index: One or several indexes are missing or invalid, results hold data from the other indexes: indexes: foo, bar",
      ],
    });
    expect(formatReport(checkShape(DATADOG_SEARCH_FIELDS, typical))).toEqual([]);
    const events = typeof typical === "object" && typical !== null && "data" in typical && Array.isArray(typical.data) ? typical.data : [];
    expect(normalizeDatadogEvents(events, {}, { now: NOW }).entries).toEqual([
      {
        timestamp: Date.UTC(2026, 10, 1, 12, 0, 0, 320),
        ip: "192.0.2.17",
        method: "GET",
        path: "/productos/3",
        status: 200,
        userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        country: "AR",
      },
    ]);
  });

  it.each(DATADOG_SEARCH_FIELDS.filter((field) => field.use === "required"))(
    "cannot turn an event without $path into a log entry, and names the path",
    async (field) => {
      const broken = deleteAt(typical, field.path);
      expect(isFullyAccepted(await parseDatadogSearchResponse(broken, NOW))).toBe(false);
      const report = checkShape(DATADOG_SEARCH_FIELDS, broken);
      expect(isBroken(report)).toBe(true);
      expect(report.missing.map((issue) => issue.path.replace(/\[\d+\]/g, "[]"))).toContain(field.path);
    },
  );

  it.each(DATADOG_SEARCH_FIELDS.filter((field) => field.use !== "required"))(
    "still parses and normalizes when the non-required field $path is absent",
    async (field) => {
      expect(isFullyAccepted(await parseDatadogSearchResponse(deleteAt(typical, field.path), NOW))).toBe(true);
    },
  );

  it("fails the stored missing-field fixture with a readable diff and a skip reason", async () => {
    const broken = fixture("search.missing-required");
    expect(await parseDatadogSearchResponse(broken, NOW)).toMatchObject({ ok: true, skipped: { missing_timestamp: 1 } });
    expect(formatReport(checkShape(DATADOG_SEARCH_FIELDS, broken))).toEqual([
      "- MISSING  data[0].attributes.timestamp (expected string|number)",
      "- MISSING  data[0].attributes.attributes (expected object)",
    ]);
  });

  it("rejects the whole page when a field the schema reads has the wrong type", async () => {
    const broken = setAt(typical, "data", { 0: {} });
    expect(await parseDatadogSearchResponse(broken, NOW)).toEqual({ ok: false, error: "invalid_response: data: invalid_type" });
    expect(checkShape(DATADOG_SEARCH_FIELDS, broken).mistyped).toEqual([{ path: "data", expected: "array", found: "object" }]);
  });

  it("rejects the whole page on a null cursor: the schema only accepts a string or no key at all", async () => {
    const nullCursor = setAt(typical, "meta.page.after", null);
    expect(await parseDatadogSearchResponse(nullCursor, NOW)).toEqual({
      ok: false,
      error: "invalid_response: meta.page.after: invalid_type",
    });
    expect(checkShape(DATADOG_SEARCH_FIELDS, nullCursor).mistyped).toEqual([
      { path: "meta.page.after", expected: "string", found: "null" },
    ]);
  });

  it("parses a response with fields we do not know and makes every one of them visible", async () => {
    const extra = fixture("search.unknown-fields");
    expect(isFullyAccepted(await parseDatadogSearchResponse(extra, NOW))).toBe(true);
    const report = checkShape(DATADOG_SEARCH_FIELDS, extra);
    expect(isBroken(report)).toBe(false);
    expect(report.unknown.map((issue) => issue.path).sort()).toEqual([
      "data[0].attributes.trace_id",
      "data[0].relationships",
      "included",
      "meta.page.total",
      "meta.search_engine",
    ]);
  });

  it("does not treat the log's own attributes as part of the contract", () => {
    const custom = setAt(typical, "data[].attributes.attributes", { anything: { the: "customer logs" } });
    expect(formatReport(checkShape(DATADOG_SEARCH_FIELDS, custom))).toEqual([]);
  });

  it("lists each contract path once", () => {
    expect(new Set(DATADOG_SEARCH_FIELDS.map((field) => field.path)).size).toBe(DATADOG_SEARCH_FIELDS.length);
  });
});

describe("Datadog HTTP intake response contract (lab seeder)", () => {
  const entry: NormalizedLogEntry = { timestamp: NOW - 1000, ip: "192.0.2.17", method: "GET", path: "/", status: 200 };
  const meta = { service: "immune-lab", ddsource: "immune-lab" };
  const seed = (body: string, status: number) =>
    labSeedDatadogLogs(
      { site: "datadoghq.com", apiKey: API_KEY, now: NOW, fetch: fakeFetch([() => new Response(body, { status })]).fetch },
      [entry],
      meta,
    );

  it.each([
    ["the documented empty object", raw("intake.accepted")],
    ["a body with fields we do not know", raw("intake.accepted.unknown-fields")],
    ["no body at all", ""],
  ])("counts the batch as sent on 202 with %s: only the status is read", async (_label, body) => {
    expect(await seed(body, 202)).toMatchObject({ ok: true, value: { sent: 1, batches: 1 } });
  });

  it("fails with the status and the provider's reason when the batch is not accepted", async () => {
    expect(await seed(raw("intake.rejected"), 400)).toEqual({
      ok: false,
      error: { error: { code: "http", status: 400, detail: "Bad Request: Malformed payload" }, sent: 0 },
    });
  });
});

describe("Datadog contract canary", () => {
  const env = { DD_API_KEY: API_KEY, DD_APP_KEY: APP_KEY, DD_SITE: "datadoghq.eu" };

  it("makes one bounded search and exits 0 on the documented shape", async () => {
    const { fetch, calls } = fakeFetch([() => json(typical)]);
    const outcome = await runDatadogCanary(env, fetch, NOW);
    expect(outcome.exitCode).toBe(0);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://api.datadoghq.eu/api/v2/logs/events/search");
    expect(calls[0]?.body).toEqual({
      filter: { query: "*", from: "2026-10-31T12:05:00.000Z", to: "2026-11-01T12:05:00.000Z" },
      sort: "timestamp",
      page: { limit: 1 },
    });
    expect(outcome.lines.at(-1)).toBe("OK: the response matches the contract");
  });

  it("takes the query and the window from the environment", async () => {
    const { fetch, calls } = fakeFetch([() => json(typical)]);
    await runDatadogCanary({ ...env, DD_CANARY_QUERY: "service:web", DD_CANARY_WINDOW_MINUTES: "15" }, fetch, NOW);
    expect(calls[0]?.body).toMatchObject({ filter: { query: "service:web", from: "2026-11-01T11:50:00.000Z" } });
    expect((await runDatadogCanary({ ...env, DD_CANARY_WINDOW_MINUTES: "soon" }, fetch, NOW)).exitCode).toBe(2);
    expect(calls).toHaveLength(1);
  });

  it("exits 1 with the diff when a field we depend on is gone", async () => {
    const outcome = await runDatadogCanary(env, fakeFetch([() => json(fixture("search.missing-required"))]).fetch, NOW);
    expect(outcome.exitCode).toBe(1);
    expect(outcome.lines).toContain("- MISSING  data[0].attributes.timestamp (expected string|number)");
  });

  it("exits 1 when the schema rejects the response", async () => {
    const outcome = await runDatadogCanary(env, fakeFetch([() => json(setAt(typical, "meta.page.after", null))]).fetch, NOW);
    expect(outcome.exitCode).toBe(1);
    expect(outcome.lines.some((line) => line.startsWith("parser: REJECTED"))).toBe(true);
    expect(outcome.lines).toContain("~ MISTYPED meta.page.after (expected string, found null)");
  });

  it("exits 3 and lists the unknown fields while the parser still accepts", async () => {
    const outcome = await runDatadogCanary(env, fakeFetch([() => json(fixture("search.unknown-fields"))]).fetch, NOW);
    expect(outcome.exitCode).toBe(3);
    expect(outcome.lines).toContain("+ UNKNOWN  included (array, not in contract)");
  });

  it("exits 4 when there is no event to validate", async () => {
    const outcome = await runDatadogCanary(env, fakeFetch([() => json({ data: [], meta: { status: "done" } })]).fetch, NOW);
    expect(outcome.exitCode).toBe(4);
  });

  it("does not call a non-HTTP log a contract break", async () => {
    const plain = setAt(typical, "data[].attributes.attributes", { level: "info" });
    const outcome = await runDatadogCanary(env, fakeFetch([() => json(plain)]).fetch, NOW);
    expect(outcome.exitCode).toBe(0);
    expect(outcome.lines.some((line) => line.includes("not normalized with the default field mapping (missing_ip)"))).toBe(true);
  });

  it.each([
    [403, { errors: ["Forbidden"] }],
    [429, {}],
    [500, {}],
  ])("exits 2 on HTTP %i without retrying", async (status, body) => {
    const { fetch, calls } = fakeFetch([() => json(body, status)]);
    expect((await runDatadogCanary(env, fetch, NOW)).exitCode).toBe(2);
    expect(calls).toHaveLength(1);
  });

  it("exits 2 without credentials, on an unknown site and without network", async () => {
    const { fetch, calls } = fakeFetch([() => json(typical)]);
    expect((await runDatadogCanary({}, fetch, NOW)).exitCode).toBe(2);
    expect((await runDatadogCanary({ ...env, DD_SITE: "example.com" }, fetch, NOW)).exitCode).toBe(2);
    expect(calls).toHaveLength(0);
    const offline = fakeFetch([
      () => {
        throw new Error(`connect failed with ${API_KEY}`);
      },
    ]);
    const outcome = await runDatadogCanary(env, offline.fetch, NOW);
    expect(outcome.exitCode).toBe(2);
    expect(outcome.lines.join("\n")).not.toContain(API_KEY);
  });

  it("never prints the keys, even when the provider echoes them", async () => {
    const echo = setAt(setAt(fixture("search.unknown-fields"), API_KEY, 1), APP_KEY, 1);
    const outcome = await runDatadogCanary(env, fakeFetch([() => json(echo)]).fetch, NOW);
    const text = outcome.lines.join("\n");
    expect(outcome.exitCode).toBe(3);
    expect(text).not.toContain(API_KEY);
    expect(text).not.toContain(APP_KEY);
    expect(text).toContain("[redacted]");
  });
});
