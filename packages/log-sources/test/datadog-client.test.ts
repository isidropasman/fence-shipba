import { describe, expect, it } from "vitest";
import { type DatadogSearchConfig, pullDatadogLogs, searchDatadogLogs } from "../src/datadog";
import { DATADOG_SITES } from "../src/datadog-site";
import { API_KEY, APP_KEY, type Reply, T0, datadogEvent, fakeFetch, hang, json, page } from "./fake-datadog";

const QUERY = { query: "service:web", from: T0 - 3_600_000, to: T0 };

function client(replies: Reply[], overrides: Partial<DatadogSearchConfig> = {}) {
  const fake = fakeFetch(replies);
  const waits: number[] = [];
  const config: DatadogSearchConfig = {
    site: "datadoghq.com",
    apiKey: API_KEY,
    applicationKey: APP_KEY,
    fetch: fake.fetch,
    sleep: async (ms) => {
      waits.push(ms);
    },
    ...overrides,
  };
  return { config, calls: fake.calls, waits };
}

const events = (count: number, offset = 0) =>
  Array.from({ length: count }, (_, i) =>
    datadogEvent({ timestamp: T0 - 60_000 + offset + i, ip: "203.0.113.5" }),
  );

describe("searchDatadogLogs", () => {
  it("sends the documented request to the site's API host", async () => {
    const { config, calls } = client([() => page(events(2))], { site: "us5.datadoghq.com" });
    const result = await searchDatadogLogs(config, { ...QUERY, indexes: ["main"] });
    expect(result).toMatchObject({ ok: true, value: { pages: 1, truncated: null, warnings: [] } });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://api.us5.datadoghq.com/api/v2/logs/events/search");
    expect(calls[0]?.redirect).toBe("error");
    expect(calls[0]?.headers).toMatchObject({
      "DD-API-KEY": API_KEY,
      "DD-APPLICATION-KEY": APP_KEY,
      "Content-Type": "application/json",
    });
    expect(calls[0]?.body).toEqual({
      filter: {
        query: "service:web",
        from: new Date(QUERY.from).toISOString(),
        to: new Date(QUERY.to).toISOString(),
        indexes: ["main"],
      },
      sort: "timestamp",
      page: { limit: 1000 },
    });
  });

  it("follows the cursor until Datadog stops returning one", async () => {
    const { config, calls } = client(
      [() => page(events(3), "c1"), () => page(events(3, 10), "c2"), () => page(events(1, 20))],
      { pageLimit: 3 },
    );
    const result = await searchDatadogLogs(config, QUERY);
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.events).toHaveLength(7);
    expect(result.value).toMatchObject({ pages: 3, truncated: null });
    expect(calls.map((call) => (call.body as { page: unknown }).page)).toEqual([
      { limit: 3 },
      { limit: 3, cursor: "c1" },
      { limit: 3, cursor: "c2" },
    ]);
  });

  it("stops at the page cap and says so", async () => {
    const { config, calls } = client([() => page(events(2), "more")], { pageLimit: 2, maxPages: 3 });
    const result = await searchDatadogLogs(config, QUERY);
    if (!result.ok) throw new Error(result.error.code);
    expect(calls).toHaveLength(3);
    expect(result.value.events).toHaveLength(6);
    expect(result.value.truncated).toBe("max_pages");
  });

  it("stops at the event cap without requesting more than it will keep", async () => {
    const { config, calls } = client(
      [(call) => page(events((call.body as { page: { limit: number } }).page.limit), "more")],
      { pageLimit: 4, maxEvents: 10 },
    );
    const result = await searchDatadogLogs(config, QUERY);
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.events).toHaveLength(10);
    expect(result.value.truncated).toBe("max_events");
    expect(calls.map((call) => (call.body as { page: { limit: number } }).page.limit)).toEqual([4, 4, 2]);
  });

  it("waits for the advertised reset on 429 and then continues", async () => {
    const limited = () => json({ errors: ["Rate limit exceeded"] }, 429, { "x-ratelimit-reset": "7" });
    const { config, calls, waits } = client([limited, limited, () => page(events(1))]);
    const result = await searchDatadogLogs(config, QUERY);
    expect(result).toMatchObject({ ok: true, value: { pages: 1 } });
    expect(waits).toEqual([7000, 7000]);
    expect(calls).toHaveLength(3);
  });

  it("gives up on 429 after the retry budget", async () => {
    const { config, calls, waits } = client([() => json({}, 429, { "x-ratelimit-reset": "2" })], {
      maxRateLimitRetries: 2,
    });
    expect(await searchDatadogLogs(config, QUERY)).toEqual({
      ok: false,
      error: { code: "rate_limited", retryAfterMs: 2000, attempts: 3 },
    });
    expect(waits).toEqual([2000, 2000]);
    expect(calls).toHaveLength(3);
  });

  it("does not wait for a reset longer than the allowed wait", async () => {
    const { config, waits } = client([() => json({}, 429, { "x-ratelimit-reset": "3600" })]);
    expect(await searchDatadogLogs(config, QUERY)).toEqual({
      ok: false,
      error: { code: "rate_limited", retryAfterMs: 3_600_000, attempts: 1 },
    });
    expect(waits).toEqual([]);
  });

  it("backs off with a bounded default when 429 carries no reset header", async () => {
    const { config, waits } = client([() => json({}, 429), () => json({}, 429), () => page([])]);
    expect((await searchDatadogLogs(config, QUERY)).ok).toBe(true);
    expect(waits).toEqual([1000, 2000]);
  });

  it("turns 403 into an http error with Datadog's own message", async () => {
    const { config, calls } = client([() => json({ errors: ["Forbidden"] }, 403)]);
    expect(await searchDatadogLogs(config, QUERY)).toEqual({
      ok: false,
      error: { code: "http", status: 403, detail: "Forbidden" },
    });
    expect(calls).toHaveLength(1);
  });

  it("reads the object form of the error body", async () => {
    const body = { errors: [{ status: "400", title: "Bad Request", detail: "invalid query" }] };
    const { config } = client([() => json(body, 400)]);
    expect(await searchDatadogLogs(config, QUERY)).toEqual({
      ok: false,
      error: { code: "http", status: 400, detail: "Bad Request: invalid query" },
    });
  });

  it("aborts a request that outlives the timeout", async () => {
    const { config } = client([hang], { timeoutMs: 20 });
    expect(await searchDatadogLogs(config, QUERY)).toEqual({
      ok: false,
      error: { code: "timeout", timeoutMs: 20 },
    });
  });

  it("rejects a site outside the closed list before any request", async () => {
    for (const site of ["datadoghq.com.attacker.example", "attacker.example/x?", "", "api.datadoghq.com"]) {
      const { config, calls } = client([() => page([])], { site });
      expect(await searchDatadogLogs(config, QUERY)).toEqual({ ok: false, error: { code: "invalid_site" } });
      expect(calls).toHaveLength(0);
    }
    for (const site of DATADOG_SITES) {
      const { config, calls } = client([() => page([])], { site });
      expect((await searchDatadogLogs(config, QUERY)).ok).toBe(true);
      expect(calls[0]?.url).toBe(`https://api.${site}/api/v2/logs/events/search`);
    }
  });

  it("rejects an inverted window, an empty query and unusable keys", async () => {
    const { config, calls } = client([() => page([])]);
    const codes = await Promise.all([
      searchDatadogLogs(config, { ...QUERY, from: T0, to: T0 }),
      searchDatadogLogs(config, { ...QUERY, query: "  " }),
      searchDatadogLogs({ ...config, apiKey: "" }, QUERY),
      searchDatadogLogs({ ...config, applicationKey: "abc\r\nX-Injected: 1" }, QUERY),
      searchDatadogLogs({ ...config, maxPages: 0 }, QUERY),
    ]);
    expect(codes.map((result) => (result.ok ? "ok" : result.error.code))).toEqual(
      Array(5).fill("invalid_config"),
    );
    expect(calls).toHaveLength(0);
  });

  it("rejects a body that is not the documented shape", async () => {
    const notJson = client([() => new Response("<html>gateway</html>", { status: 200 })]);
    expect(await searchDatadogLogs(notJson.config, QUERY)).toMatchObject({
      ok: false,
      error: { code: "invalid_response" },
    });
    const wrongShape = client([() => json({ data: { not: "an array" } })]);
    expect(await searchDatadogLogs(wrongShape.config, QUERY)).toMatchObject({
      ok: false,
      error: { code: "invalid_response" },
    });
    const tooLarge = client([() => page(events(50))], { maxResponseBytes: 200 });
    expect(await searchDatadogLogs(tooLarge.config, QUERY)).toEqual({
      ok: false,
      error: { code: "response_too_large", limit: 200 },
    });
  });

  it("surfaces Datadog warnings and a search that timed out server-side", async () => {
    const { config } = client([
      () =>
        json({
          data: [],
          meta: {
            status: "timeout",
            warnings: [{ code: "unknown_index", title: "One or several indexes are missing" }],
          },
        }),
    ]);
    const result = await searchDatadogLogs(config, QUERY);
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.warnings).toEqual([
      "search_timeout: partial results",
      "unknown_index: One or several indexes are missing",
    ]);
  });

  it("never lets a key reach an error, whatever the failure", async () => {
    const leak = `key=${API_KEY} app=${APP_KEY}`;
    const scenarios: Reply[][] = [
      [() => json({ errors: [`Forbidden for ${leak}`] }, 403)],
      [() => json({ errors: [{ title: "Bad Request", detail: leak }] }, 400)],
      [() => new Response(leak, { status: 500 })],
      [
        () => {
          throw new Error(`connect ECONNREFUSED while sending ${leak}`);
        },
      ],
      [() => json({}, 429, { "x-ratelimit-reset": "9999" })],
      [() => new Response(`{"data": "${leak}"}`, { status: 200 })],
      [() => new Response(leak, { status: 200 })],
      [hang],
    ];
    const failures = [];
    for (const replies of scenarios) {
      const { config } = client(replies, { timeoutMs: 20 });
      const result = await searchDatadogLogs(config, QUERY);
      expect(result.ok).toBe(false);
      failures.push(result);
    }
    const { config } = client([() => page([])]);
    failures.push(await searchDatadogLogs({ ...config, site: `${API_KEY}.example` }, QUERY));
    failures.push(await searchDatadogLogs({ ...config, apiKey: `${API_KEY}\n` }, QUERY));
    const serialized = JSON.stringify(failures);
    expect(serialized).not.toContain(API_KEY);
    expect(serialized).not.toContain(APP_KEY);
    expect(serialized).toContain("[redacted]");
  });
});

describe("pullDatadogLogs", () => {
  it("normalizes every page and reports what was dropped", async () => {
    const bad = datadogEvent({ timestamp: T0 - 1000, ip: "10.0.0.300" });
    const { config } = client([() => page([...events(2), bad], "c1"), () => page(events(2, 500))], {
      pageLimit: 3,
    });
    const result = await pullDatadogLogs(config, QUERY, {}, { now: T0 });
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value).toMatchObject({
      received: 5,
      pages: 2,
      truncated: null,
      skipped: { invalid_ip: 1 },
    });
    expect(result.value.entries).toHaveLength(4);
    const timestamps = result.value.entries.map((entry) => entry.timestamp);
    expect(timestamps).toEqual([...timestamps].sort((a, b) => a - b));
  });
});
