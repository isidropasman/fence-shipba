import { describe, expect, it } from "vitest";
import { DEFAULT_DRAIN_PARSE_LIMITS, parseVercelLogDrain } from "../src/vercel";

function record(overrides: Record<string, unknown> = {}, proxy: Record<string, unknown> | null = {}) {
  return {
    id: "1573817187330377061717300000",
    deploymentId: "dpl_233NRGRjVZX1caZrXWtz5g1TAksD",
    source: "lambda",
    host: "my-app.vercel.app",
    timestamp: 1573817187330,
    projectId: "gdufoJxB6b9b1fEqr1jUtFkyavUU",
    level: "info",
    ...(proxy === null
      ? {}
      : {
          proxy: {
            timestamp: 1573817250172,
            method: "get",
            host: "my-app.vercel.app",
            path: "/api/items?foo=bar",
            userAgent: ["Mozilla/5.0 Chrome/131.0"],
            region: "gru1",
            statusCode: 200,
            clientIp: "190.2.3.4",
            ...proxy,
          },
        }),
    ...overrides,
  };
}

function parsed(body: string, limits = DEFAULT_DRAIN_PARSE_LIMITS) {
  const result = parseVercelLogDrain(body, limits);
  if (!result.ok) throw new Error(`expected ok, got ${result.error.code}`);
  return result.value;
}

describe("parseVercelLogDrain", () => {
  it("keeps the documented firewall fields when the drain carries them", () => {
    const body = `${JSON.stringify(record({}, { statusCode: 429, wafAction: "RATE_LIMIT", wafRuleId: "rule_gAHz8jtSB1Gy" }))}\n${JSON.stringify(record({}, { statusCode: 429 }))}`;
    const [limited, bare] = parsed(body).entries;
    expect(limited).toMatchObject({ status: 429, wafAction: "rate_limit", wafRuleId: "rule_gAHz8jtSB1Gy" });
    // A 429 without the firewall field stays a plain 429: nothing is inferred from the status.
    expect(bare?.status).toBe(429);
    expect(bare && "wafAction" in bare).toBe(false);
  });

  it("normalizes an NDJSON batch", () => {
    const body = `${JSON.stringify(record())}\r\n${JSON.stringify(record({}, { clientIp: "2001:db8::1", method: "POST", statusCode: 403 }))}\n`;
    const report = parsed(body);
    expect(report.format).toBe("ndjson");
    expect(report.received).toBe(2);
    expect(report.entries).toEqual([
      {
        timestamp: 1573817250172,
        ip: "190.2.3.4",
        userAgent: "Mozilla/5.0 Chrome/131.0",
        method: "GET",
        path: "/api/items",
        query: "foo=bar",
        status: 200,
      },
      {
        timestamp: 1573817250172,
        ip: "2001:db8::1",
        userAgent: "Mozilla/5.0 Chrome/131.0",
        method: "POST",
        path: "/api/items",
        query: "foo=bar",
        status: 403,
      },
    ]);
  });

  it("keeps the query string apart from the path, bounded, and omits it when there is none", () => {
    const report = parsed(
      [record({}, { path: "/search?q=1%27%20or%201=1--&page=2" }), record({ requestId: "b" }, { path: "/plain" }), record({ requestId: "c" }, { path: "/empty?" }), record({ requestId: "d" }, { path: `/long?${"a".repeat(5000)}` })]
        .map((r) => JSON.stringify(r))
        .join("\n"),
    );
    expect(report.entries.map((e) => [e.path, e.query])).toEqual([
      ["/search", "q=1%27%20or%201=1--&page=2"],
      ["/plain", undefined],
      ["/empty", undefined],
      ["/long", "a".repeat(2048)],
    ]);
  });

  it("normalizes a JSON array batch", () => {
    const report = parsed(
      JSON.stringify([record(), record({}, { userAgent: undefined, path: undefined }), 7]),
    );
    expect(report.format).toBe("json-array");
    expect(report.received).toBe(3);
    expect(report.entries).toHaveLength(1);
    expect(report.skipped.incomplete).toBe(1);
    expect(report.skipped.invalid).toBe(1);
  });

  it("falls back to the top-level path and status code", () => {
    const report = parsed(
      JSON.stringify(
        record({ path: "/fallback", statusCode: 502 }, { path: undefined, statusCode: undefined }),
      ),
    );
    expect(report.entries[0]).toMatchObject({ path: "/fallback", status: 502 });
  });

  it("counts and drops invalid lines without failing the batch", () => {
    const lines = [
      JSON.stringify(record()),
      "{not json",
      JSON.stringify({ hello: "world" }),
      JSON.stringify(record({}, { clientIp: "999.1.1.1" })),
      JSON.stringify(record({}, { timestamp: "yesterday" })),
      JSON.stringify(record({ source: "build" }, null)),
      JSON.stringify(record({}, { clientIp: undefined })),
    ];
    const report = parsed(lines.join("\n"));
    expect(report.received).toBe(7);
    expect(report.entries).toHaveLength(1);
    expect(report.skipped).toMatchObject({ invalid: 4, nonRequest: 1, missingClientIp: 1 });
  });

  it("counts one request once when several records share a request id", () => {
    const lines = [
      record({ requestId: "req-1", message: "first log line" }),
      record({ requestId: "req-1", message: "second log line" }),
      record({ requestId: "req-2" }),
    ].map((r) => JSON.stringify(r));
    const report = parsed(lines.join("\n"));
    expect(report.entries).toHaveLength(2);
    expect(report.skipped.duplicate).toBe(1);
  });

  it("rejects a batch over the byte cap", () => {
    const body = JSON.stringify(record());
    const result = parseVercelLogDrain(body, {
      ...DEFAULT_DRAIN_PARSE_LIMITS,
      maxBatchBytes: body.length - 1,
    });
    expect(result).toEqual({
      ok: false,
      error: { code: "batch_too_large", bytes: body.length, limit: body.length - 1 },
    });
  });

  it("drops lines over the line cap and keeps the rest", () => {
    const big = JSON.stringify(record({ message: "x".repeat(2000) }));
    const small = JSON.stringify(record());
    const report = parsed(`${big}\n${small}`, { ...DEFAULT_DRAIN_PARSE_LIMITS, maxLineBytes: 1500 });
    expect(report.entries).toHaveLength(1);
    expect(report.skipped.oversizedLine).toBe(1);
  });

  it("stops accepting records past the entry cap in both formats", () => {
    const records = Array.from({ length: 5 }, (_, i) => record({ requestId: `r${i}` }));
    const limits = { ...DEFAULT_DRAIN_PARSE_LIMITS, maxEntries: 3 };
    const ndjson = parsed(records.map((r) => JSON.stringify(r)).join("\n"), limits);
    const array = parsed(JSON.stringify(records), limits);
    for (const report of [ndjson, array]) {
      expect(report.received).toBe(5);
      expect(report.entries).toHaveLength(3);
      expect(report.skipped.overEntryLimit).toBe(2);
    }
  });

  it("fails on a malformed JSON array and accepts an empty body", () => {
    expect(parseVercelLogDrain('[{"a":1},')).toEqual({ ok: false, error: { code: "invalid_json_array" } });
    expect(parsed("").entries).toEqual([]);
  });
});
