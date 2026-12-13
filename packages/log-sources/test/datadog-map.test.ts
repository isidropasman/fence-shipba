import { describe, expect, it } from "vitest";
import { datadogFieldMappingSchema, mapDatadogEvent, normalizeDatadogEvents } from "../src/datadog";
import { CHROME, T0, datadogEvent } from "./fake-datadog";

const ISO = new Date(T0).toISOString();
const options = { now: T0 };

function event(attributes: Record<string, unknown>, timestamp: unknown = ISO, id = "evt"): unknown {
  return { id, type: "log", attributes: { timestamp, service: "web", attributes } };
}

describe("mapDatadogEvent", () => {
  it("maps the standard HTTP attributes when nested", () => {
    const outcome = mapDatadogEvent(
      event({
        http: {
          method: "post",
          url: "https://shop.example.com/ignored",
          url_details: { path: "/api/login", queryString: { next: "/" } },
          status_code: 401,
          useragent: CHROME,
        },
        network: { client: { ip: "203.0.113.9", geoip: { country: { iso_code: "ar" } } } },
      }),
      {},
      options,
    );
    expect(outcome).toEqual({
      ok: true,
      id: "evt",
      value: {
        timestamp: T0,
        ip: "203.0.113.9",
        method: "POST",
        path: "/api/login",
        status: 401,
        userAgent: CHROME,
        country: "AR",
      },
    });
  });

  it("maps the same attributes when they arrive as dotted keys", () => {
    const outcome = mapDatadogEvent(
      event({
        "http.method": "GET",
        "http.url": "https://shop.example.com/productos/3?ref=home",
        "http.status_code": "200",
        "http.useragent": "curl/8.5.0",
        "network.client.ip": "2001:db8::10",
        "network.client.geoip.country.iso_code": "BR",
      }),
      {},
      options,
    );
    expect(outcome).toMatchObject({
      ok: true,
      value: { ip: "2001:db8::10", method: "GET", path: "/productos/3", status: 200, country: "BR" },
    });
  });

  it("applies a declarative remap, including the timestamp and extra fields", () => {
    const mapping = datadogFieldMappingSchema.parse({
      timestamp: "req.started_at",
      timestampFormat: "epoch-seconds",
      ip: ["req.forwarded_for", "req.remote_addr"],
      method: "req.verb",
      path: "req.uri",
      status: "res.code",
      userAgent: "req.headers.user-agent",
      asn: "edge.asn",
    });
    const outcome = mapDatadogEvent(
      event(
        {
          req: {
            started_at: T0 / 1000 - 60,
            remote_addr: "198.51.100.4",
            verb: "DELETE",
            uri: "/v2/items/9?force=1",
            headers: { "user-agent": "internal-cli/3" },
          },
          res: { code: 204 },
          edge: { asn: 64500 },
        },
        "2020-01-01T00:00:00Z",
      ),
      mapping,
      options,
    );
    expect(outcome).toMatchObject({
      ok: true,
      value: {
        timestamp: T0 - 60_000,
        ip: "198.51.100.4",
        method: "DELETE",
        path: "/v2/items/9",
        status: 204,
        userAgent: "internal-cli/3",
        asn: 64500,
      },
    });
  });

  it("requires a format when the timestamp is remapped", () => {
    expect(datadogFieldMappingSchema.safeParse({ timestamp: "ts" }).success).toBe(false);
    expect(datadogFieldMappingSchema.safeParse({ ip: "client.addr" }).success).toBe(true);
  });

  it("reports why an event does not map", () => {
    const http = { method: "GET", url_details: { path: "/" }, status_code: 200 };
    const network = { client: { ip: "203.0.113.9" } };
    const reason = (value: unknown) => {
      const outcome = mapDatadogEvent(value, {}, options);
      return outcome.ok ? "mapped" : outcome.error;
    };
    expect(reason(event({ http, network }))).toBe("mapped");
    expect(reason(event({ http }))).toBe("missing_ip");
    expect(reason(event({ http, network: { client: { ip: "not-an-ip" } } }))).toBe("invalid_ip");
    expect(reason(event({ http: { ...http, method: "BREW" }, network }))).toBe("invalid_method");
    expect(reason(event({ http: { ...http, status_code: 700 }, network }))).toBe("invalid_status");
    expect(reason(event({ http: { method: "GET", status_code: 200 }, network }))).toBe("missing_path");
    expect(reason(event({ http, network }, "2001-01-01T00:00:00Z"))).toBe("timestamp_out_of_range");
    expect(reason(event({ http, network }, "last tuesday"))).toBe("invalid_timestamp");
    expect(reason(event({ message: "worker started" }))).toBe("missing_ip");
    expect(reason({ id: "x" })).toBe("invalid_event");
    expect(reason("log line")).toBe("invalid_event");
    expect(reason({ attributes: { attributes: "text" } })).toBe("invalid_event");
  });

  it("accepts an epoch-millisecond event timestamp", () => {
    const outcome = mapDatadogEvent(
      event(
        { http: { method: "GET", url: "/x", status_code: 200 }, network: { client: { ip: "203.0.113.9" } } },
        T0,
      ),
      {},
      options,
    );
    expect(outcome).toMatchObject({ ok: true, value: { timestamp: T0, path: "/x" } });
  });
});

describe("normalizeDatadogEvents", () => {
  it("counts skips by reason, collapses repeated ids and orders by time", () => {
    const late = datadogEvent({ timestamp: T0 + 2000, ip: "203.0.113.1" });
    const early = datadogEvent({ timestamp: T0 + 1000, ip: "203.0.113.2" });
    const report = normalizeDatadogEvents(
      [late, early, late, datadogEvent({ timestamp: T0, ip: "nope" }), 7, { attributes: {} }],
      {},
      options,
    );
    expect(report.received).toBe(6);
    expect(report.entries.map((entry) => entry.ip)).toEqual(["203.0.113.2", "203.0.113.1"]);
    expect(report.skipped).toEqual({ duplicate: 1, invalid_ip: 1, invalid_event: 1, missing_timestamp: 1 });
  });
});
