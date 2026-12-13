import { describe, expect, it } from "vitest";
import type { FieldMapping } from "../src/fields";
import { parseGenericLogs } from "../src/generic";
import { T0 } from "./fake-datadog";

const MAPPING: FieldMapping = {
  timestamp: "ts",
  timestampFormat: "epoch-ms",
  ip: "client.ip",
  method: "req.method",
  path: "req.url",
  status: "res.status",
  userAgent: "req.headers.user-agent",
  country: "client.country",
  asn: "client.asn",
};
const normalize = { now: T0 };

const record = (i: number, overrides: Record<string, unknown> = {}) => ({
  ts: T0 - 1000 + i,
  client: { ip: `203.0.113.${(i % 200) + 1}`, country: "uy", asn: 6057 },
  req: { method: "get", url: `/items/${i}?page=2`, headers: { "user-agent": "curl/8.5.0" } },
  res: { status: 200 },
  ...overrides,
});
const ndjson = (records: unknown[]) =>
  records.map((r) => (typeof r === "string" ? r : JSON.stringify(r))).join("\n");

describe("parseGenericLogs", () => {
  it("maps NDJSON through the declared fields", () => {
    const result = parseGenericLogs(`${ndjson([record(0), record(1)])}\n\n`, MAPPING, { normalize });
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value).toMatchObject({ format: "ndjson", received: 2, skipped: {} });
    expect(result.value.entries[0]).toEqual({
      timestamp: T0 - 1000,
      ip: "203.0.113.1",
      method: "GET",
      path: "/items/0",
      status: 200,
      userAgent: "curl/8.5.0",
      country: "UY",
      asn: 6057,
    });
  });

  it("maps a JSON array, with flattened keys and an ISO timestamp", () => {
    const mapping: FieldMapping = {
      timestamp: ["time", "@timestamp"],
      timestampFormat: "iso8601",
      ip: "remote_addr",
      method: "request.method",
      path: "request.uri",
      status: "status",
    };
    const body = JSON.stringify([
      {
        "@timestamp": new Date(T0).toISOString(),
        remote_addr: "2001:db8::7",
        "request.method": "POST",
        "request.uri": "https://api.example.com/v1/orders?dry=1",
        status: "201",
      },
    ]);
    const result = parseGenericLogs(body, mapping, { normalize });
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.format).toBe("json-array");
    expect(result.value.entries).toEqual([
      { timestamp: T0, ip: "2001:db8::7", method: "POST", path: "/v1/orders", status: 201 },
    ]);
  });

  it("counts and drops invalid lines by reason", () => {
    const body = ndjson([
      record(0),
      "{not json",
      '"just a string"',
      "[1,2]",
      record(1, { client: { ip: "300.1.1.1" } }),
      record(2, { res: {} }),
      record(3, { ts: "soon" }),
      record(4, { ts: T0 - 1000 * 24 * 60 * 60 * 1000 }),
      record(5, { req: { method: "FETCH", url: "/" } }),
      record(6, { req: { method: "GET", url: "no-slash" } }),
    ]);
    const result = parseGenericLogs(body, MAPPING, { normalize });
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.received).toBe(10);
    expect(result.value.entries).toHaveLength(1);
    expect(result.value.skipped).toEqual({
      invalid_json: 1,
      not_an_object: 2,
      invalid_ip: 1,
      missing_status: 1,
      invalid_timestamp: 1,
      timestamp_out_of_range: 1,
      invalid_method: 1,
      invalid_path: 1,
    });
  });

  it("rejects a batch over the byte cap before parsing it", () => {
    const body = ndjson([record(0), record(1), record(2)]);
    const limits = { maxBatchBytes: 100, maxLineBytes: 1000, maxEntries: 10 };
    expect(parseGenericLogs(body, MAPPING, { limits, normalize })).toEqual({
      ok: false,
      error: { code: "batch_too_large", bytes: Buffer.byteLength(body, "utf8"), limit: 100 },
    });
  });

  it("drops lines over the line cap and entries over the entry cap", () => {
    const big = record(1, { padding: "x".repeat(600) });
    const limits = { maxBatchBytes: 1_000_000, maxLineBytes: 400, maxEntries: 4 };
    const lines = parseGenericLogs(
      ndjson([record(0), big, record(2), record(3), record(4), record(5)]),
      MAPPING,
      {
        limits,
        normalize,
      },
    );
    if (!lines.ok) throw new Error(lines.error.code);
    expect(lines.value).toMatchObject({ received: 6, skipped: { oversized_line: 1, over_entry_limit: 2 } });
    expect(lines.value.entries).toHaveLength(3);

    const array = parseGenericLogs(
      JSON.stringify([record(0), big, record(2), record(3), record(4), record(5)]),
      MAPPING,
      {
        limits,
        normalize,
      },
    );
    if (!array.ok) throw new Error(array.error.code);
    expect(array.value).toMatchObject({ received: 6, skipped: { oversized_line: 1, over_entry_limit: 2 } });
    expect(array.value.entries).toHaveLength(3);
  });

  it("rejects a body that starts as an array but is not one", () => {
    expect(parseGenericLogs("[{", MAPPING, { normalize })).toEqual({
      ok: false,
      error: { code: "invalid_json_array" },
    });
  });

  it("returns an empty report for an empty body", () => {
    expect(parseGenericLogs("\n \n", MAPPING, { normalize })).toEqual({
      ok: true,
      value: { format: "ndjson", entries: [], received: 0, skipped: {} },
    });
  });
});
