import { describe, expect, it } from "vitest";
import { fieldMappingSchema, readFirst, readPath } from "../src/fields";
import { type RawFields, extractPath, normalizeFields, parseTimestamp } from "../src/normalize";
import { T0 } from "./fake-datadog";

const base: RawFields = { timestamp: T0, ip: "203.0.113.7", method: "get", path: "/a?b=1", status: 200 };
const normalize = (overrides: Partial<RawFields>) =>
  normalizeFields({ ...base, ...overrides }, "epoch-ms", { now: T0 });

describe("readPath", () => {
  it("reads nested objects, dotted keys and a mix of both", () => {
    expect(readPath({ http: { url_details: { path: "/n" } } }, "http.url_details.path")).toBe("/n");
    expect(readPath({ "http.url_details.path": "/d" }, "http.url_details.path")).toBe("/d");
    expect(readPath({ "http.url_details": { path: "/m" } }, "http.url_details.path")).toBe("/m");
    expect(readPath({ http: { "url_details.path": "/m2" } }, "http.url_details.path")).toBe("/m2");
  });

  it("falls back to the nested walk when the dotted key holds nothing", () => {
    expect(readPath({ "a.b": null, a: { b: 1 } }, "a.b")).toBe(1);
  });

  it("never reaches the prototype chain", () => {
    expect(readPath({}, "constructor.name")).toBeUndefined();
    expect(readPath({}, "__proto__.toString")).toBeUndefined();
    expect(readPath([1, 2], "length")).toBeUndefined();
  });

  it("readFirst takes the first path that resolves", () => {
    expect(readFirst({ b: "", c: "x" }, ["a", "b", "c"])).toBe("x");
    expect(readFirst({ a: 0 }, "a")).toBe(0);
    expect(readFirst({ a: 1 }, undefined)).toBeUndefined();
  });
});

describe("fieldMappingSchema", () => {
  it("rejects empty segments, unknown fields and a missing timestamp format", () => {
    const valid = {
      timestamp: "ts",
      timestampFormat: "epoch-ms",
      ip: "ip",
      method: "m",
      path: "p",
      status: "s",
    };
    expect(fieldMappingSchema.safeParse(valid).success).toBe(true);
    expect(fieldMappingSchema.safeParse({ ...valid, ip: "client..ip" }).success).toBe(false);
    expect(fieldMappingSchema.safeParse({ ...valid, extra: "x" }).success).toBe(false);
    expect(fieldMappingSchema.safeParse({ ...valid, timestampFormat: undefined }).success).toBe(false);
  });
});

describe("normalizeFields", () => {
  it("normalizes method, strips the query string and keeps optional fields", () => {
    expect(normalize({ userAgent: "curl/8.5", country: "ar", asn: "7303" })).toEqual({
      ok: true,
      value: {
        timestamp: T0,
        ip: "203.0.113.7",
        method: "GET",
        path: "/a",
        status: 200,
        userAgent: "curl/8.5",
        country: "AR",
        asn: 7303,
      },
    });
  });

  it("validates the client IP as IPv4 or IPv6", () => {
    expect(normalize({ ip: "2001:db8::1" }).ok).toBe(true);
    expect(normalize({ ip: "203.0.113.7, 10.0.0.1" })).toEqual({ ok: false, error: "invalid_ip" });
    expect(normalize({ ip: "999.1.1.1" })).toEqual({ ok: false, error: "invalid_ip" });
    expect(normalize({ ip: 12345 })).toEqual({ ok: false, error: "invalid_ip" });
    expect(normalize({ ip: undefined })).toEqual({ ok: false, error: "missing_ip" });
  });

  it("accepts only known methods", () => {
    expect(normalize({ method: "PROPFIND" })).toEqual({ ok: false, error: "invalid_method" });
    expect(normalize({ method: "GET /x HTTP/1.1" })).toEqual({ ok: false, error: "invalid_method" });
    expect(normalize({ method: null })).toEqual({ ok: false, error: "missing_method" });
  });

  it("accepts integer statuses from 100 to 599, as number or digits", () => {
    expect(normalize({ status: "404" })).toMatchObject({ ok: true, value: { status: 404 } });
    for (const status of [99, 600, 200.5, "2xx", "-1", true]) {
      expect(normalize({ status })).toEqual({ ok: false, error: "invalid_status" });
    }
    expect(normalize({ status: "" })).toEqual({ ok: false, error: "missing_status" });
  });

  it("drops timestamps outside the plausible range", () => {
    const day = 24 * 60 * 60 * 1000;
    expect(normalize({ timestamp: T0 - 401 * day })).toEqual({ ok: false, error: "timestamp_out_of_range" });
    expect(normalize({ timestamp: T0 + 2 * day })).toEqual({ ok: false, error: "timestamp_out_of_range" });
    expect(normalize({ timestamp: T0 - 399 * day }).ok).toBe(true);
    expect(
      normalizeFields({ ...base, timestamp: T0 - 2 * day }, "epoch-ms", { now: T0, maxPastMs: day }),
    ).toEqual({
      ok: false,
      error: "timestamp_out_of_range",
    });
    expect(normalize({ timestamp: "yesterday" })).toEqual({ ok: false, error: "invalid_timestamp" });
    expect(normalize({ timestamp: undefined })).toEqual({ ok: false, error: "missing_timestamp" });
  });

  it("truncates the user agent and long paths", () => {
    const outcome = normalize({ userAgent: "a".repeat(5000), path: `/${"p".repeat(5000)}` });
    if (!outcome.ok) throw new Error(outcome.error);
    expect(outcome.value.userAgent).toHaveLength(512);
    expect(outcome.value.path).toHaveLength(2048);
  });

  it("ignores malformed optional fields instead of dropping the entry", () => {
    const outcome = normalize({ userAgent: 42, country: "Argentina", asn: "AS7303" });
    expect(outcome).toEqual({
      ok: true,
      value: { timestamp: T0, ip: "203.0.113.7", method: "GET", path: "/a", status: 200 },
    });
  });
});

describe("extractPath", () => {
  it("separates the path from query and fragment, for paths and absolute URLs", () => {
    expect(extractPath("/login?next=/admin#top")).toBe("/login");
    expect(extractPath("https://shop.example.com/api/v1/items?id=1")).toBe("/api/v1/items");
    expect(extractPath("http://shop.example.com")).toBe("/");
    expect(extractPath("/#frag")).toBe("/");
  });

  it("rejects values that are not a path", () => {
    for (const value of ["login", "javascript:alert(1)", "ftp://host/x", "", 42, null, "https://"]) {
      expect(extractPath(value)).toBeUndefined();
    }
  });
});

describe("parseTimestamp", () => {
  it("parses each declared format and nothing else", () => {
    expect(parseTimestamp("2026-11-01T12:00:00.000Z", "iso8601")).toBe(T0);
    expect(parseTimestamp("2026-11-01T09:00:00-03:00", "iso8601")).toBe(T0);
    expect(parseTimestamp("2026-11-01", "iso8601")).toBeUndefined();
    expect(parseTimestamp(T0, "iso8601")).toBeUndefined();
    expect(parseTimestamp(String(T0), "epoch-ms")).toBe(T0);
    expect(parseTimestamp(T0 / 1000, "epoch-seconds")).toBe(T0);
    expect(parseTimestamp("1793534400.5", "epoch-seconds")).toBe(T0 + 500);
    expect(parseTimestamp("1e12", "epoch-ms")).toBeUndefined();
    expect(parseTimestamp(-5, "epoch-ms")).toBeUndefined();
  });
});
