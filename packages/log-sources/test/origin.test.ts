import { describe, expect, it } from "vitest";
import { DEFAULT_GENERIC_PARSE_LIMITS } from "../src/generic";
import { parseOriginAccessLog } from "../src/origin";

const NOW = Date.UTC(2026, 11, 13, 12, 0, 0);
const normalize = { now: NOW };
const parse = (body: string, limits = DEFAULT_GENERIC_PARSE_LIMITS) =>
  parseOriginAccessLog(body, limits, normalize);
const ndjson = (records: unknown[]) => records.map((r) => JSON.stringify(r)).join("\n");

const record = (over: Record<string, unknown> = {}) => ({
  ts: NOW - 5000,
  ip: "203.0.113.9",
  method: "GET",
  path: "/api/invoices",
  query: "page=2",
  status: 200,
  userAgent: "curl/8.5.0",
  country: "ar",
  asn: 7303,
  ...over,
});

describe("parseOriginAccessLog", () => {
  it("maps the wire format and ignores the fields it does not know", () => {
    const result = parse(ndjson([record({ requestId: "ray-1", ms: 12, extra: { nested: true } })]));
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value).toMatchObject({ format: "ndjson", received: 1, skipped: {} });
    expect(result.value.entries).toEqual([
      {
        timestamp: NOW - 5000,
        ip: "203.0.113.9",
        method: "GET",
        path: "/api/invoices",
        status: 200,
        userAgent: "curl/8.5.0",
        country: "AR",
        asn: 7303,
      },
    ]);
  });

  it("accepts an epoch or an ISO-8601 timestamp per record, and a JSON array", () => {
    const body = JSON.stringify([
      record({ ts: NOW - 3000 }),
      record({ ts: new Date(NOW - 2000).toISOString() }),
      record({ ts: String(NOW - 1000) }),
      record({ ts: "yesterday" }),
    ]);
    const result = parse(body);
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.format).toBe("json-array");
    expect(result.value.entries.map((e) => e.timestamp)).toEqual([NOW - 3000, NOW - 2000, NOW - 1000]);
    expect(result.value.skipped).toEqual({ invalid_timestamp: 1 });
  });

  it("keeps only the required fields when the optional ones are absent or malformed", () => {
    const result = parse(
      ndjson([{ ts: NOW, ip: "2001:db8::1", method: "post", path: "/login", status: 401, country: "XXX", asn: "n/a" }]),
    );
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.entries).toEqual([
      { timestamp: NOW, ip: "2001:db8::1", method: "POST", path: "/login", status: 401 },
    ]);
  });

  it("drops a repeated requestId within the batch and keeps records without one", () => {
    const result = parse(
      ndjson([
        record({ requestId: "ray-1" }),
        record({ requestId: "ray-1", status: 500 }),
        record({ requestId: "ray-2" }),
        record(),
        record(),
      ]),
    );
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.received).toBe(5);
    expect(result.value.entries.map((e) => e.status)).toEqual([200, 200, 200, 200]);
    expect(result.value.skipped).toEqual({ duplicate: 1 });
  });

  it("counts what it skips by reason", () => {
    const result = parse(
      ndjson([record({ ip: "not-an-ip" }), record({ status: 99 }), record({ path: undefined }), "text"]),
    );
    if (!result.ok) throw new Error(result.error.code);
    expect(result.value.entries).toEqual([]);
    expect(result.value.skipped).toEqual({ invalid_ip: 1, invalid_status: 1, missing_path: 1, not_an_object: 1 });
  });

  it("rejects a batch over the size limit and a broken array", () => {
    expect(parse(ndjson([record()]), { ...DEFAULT_GENERIC_PARSE_LIMITS, maxBatchBytes: 10 })).toMatchObject({
      ok: false,
      error: { code: "batch_too_large" },
    });
    expect(parse("[{")).toEqual({ ok: false, error: { code: "invalid_json_array" } });
  });
});
