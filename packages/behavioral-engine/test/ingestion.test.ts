import { describe, expect, it } from "vitest";
import { normalizeRoute, parseEvents } from "../src/index";
const row = { timestamp: 1700000000, method: "get", path: "/invoices/123?key=secret", requestId: "first" };
describe("ingestion", () => {
  it("orders, redacts and deduplicates within tenant and app", () => {
    const { events, quality } = parseEvents(
      [
        { ...row, requestId: "later", timestamp: 1700000010 },
        row,
        row,
        { ...row, tenantId: "other" },
        { ...row, timestamp: "bad" },
      ],
      "json",
    );
    expect(quality).toMatchObject({
      accepted: 3,
      total: 5,
      duplicates: 1,
      rejected: [{ row: 5 }],
      timeRange: { start: 1700000000000, end: 1700000010000 },
    });
    expect(events[0]).toMatchObject({ normalizedRoute: "/invoices/:id", method: "GET" });
    expect(JSON.stringify(events)).not.toContain("secret");
    expect(quality.capabilities).not.toContain("user-profiles");
    expect(quality.fieldCoverage.authenticationOutcome).toBe(0);
    expect(events[0]?.authenticationOutcome).toBeUndefined();
  });
  it("handles UUIDs, URL fragments and templates", () => {
    expect(normalizeRoute("https://app.test/orders/34f4d673-29b2-4a52-aad9-31556d95211c/#secret")).toBe(
      "/orders/:id",
    );
    expect(normalizeRoute("/v2/{item}")).toBe("/v2/:id");
  });
  it("groups pseudonymous identities across gaps without merging explicit sessions", () => {
    const input = [0, 1, 1802, 1803].map((dt, i) => ({
      ...row,
      timestamp: row.timestamp + dt,
      userId: "raw",
      sessionId: i === 3 ? "explicit" : undefined,
      requestId: String(i),
      authorization: "secret",
    }));
    const { events, quality } = parseEvents(JSON.stringify(input), "json", { pseudonymKey: "test" });
    expect(events[0]?.sessionId).toBe(events[1]?.sessionId);
    expect(new Set(events.map((e) => e.sessionId)).size).toBe(3);
    expect(JSON.stringify(events)).not.toMatch(/raw|explicit|secret/);
    expect(quality.capabilities).toContain("user-profiles");
  });
  it("retains good NDJSON rows among invalid ones", () => {
    const r = parseEvents(
      `${JSON.stringify(row)}\n{\n${JSON.stringify({ ...row, requestId: "x", responseSize: -1 })}`,
      "ndjson",
    );
    expect(r.events).toHaveLength(1);
    expect(r.quality.rejected.map((x) => x.row)).toEqual([2, 3]);
  });
  it("preserves numeric zero and quoted CSV fields", () => {
    const r = parseEvents(
      'timestamp,method,path,responseSize,statusCode\n2026-01-01T00:00:00Z,get,"/a,b",0,',
      "csv",
    );
    expect(r.events[0]).toMatchObject({
      responseSize: 0,
      normalizedRoute: "/a,b",
      timestamp: Date.UTC(2026, 0, 1),
    });
    expect(r.events[0]?.statusCode).toBeUndefined();
  });
  it("extracts structured request, response and identity", () => {
    const r = parseEvents(
      [
        {
          time: row.timestamp,
          req: { method: "GET", url: "/a/123", headers: { cookie: "secret" } },
          res: { statusCode: 200 },
          identity: { role: "viewer", userId: "raw" },
        },
      ],
      "logs",
    );
    expect(r.events[0]).toMatchObject({ normalizedRoute: "/a/:id", statusCode: 200, role: "viewer" });
    expect(JSON.stringify(r.events)).not.toMatch(/secret|raw/);
  });
  it("uses OTLP nanoseconds and HTTP semantic attributes", () => {
    const span = {
      traceId: "trace",
      spanId: "span",
      startTimeUnixNano: "1700000000000000000",
      endTimeUnixNano: "1700000000010000000",
      attributes: [
        { key: "http.request.method", value: { stringValue: "GET" } },
        { key: "http.route", value: { stringValue: "/path" } },
        { key: "http.response.status_code", value: { intValue: "200" } },
      ],
    };
    const r = parseEvents(
      {
        resourceSpans: [
          {
            resource: { attributes: [{ key: "service.name", value: { stringValue: "api" } }] },
            scopeSpans: [{ spans: [span] }],
          },
        ],
      },
      "otlp",
    );
    expect(r.events[0]).toMatchObject({
      traceId: "trace",
      requestId: "span",
      applicationId: "api",
      timestamp: 1700000000000,
      statusCode: 200,
    });
    expect(r.events[0]?.durationMs).toBeCloseTo(10, 3);
  });
});
it("joins operation and response telemetry without counting a request twice", () => {
  const result = parseEvents(
    [
      { ...row, businessAction: "export", sensitivity: "high" },
      { ...row, statusCode: 200, responseSize: 1000 },
    ],
    "json",
  );
  expect(result.events).toHaveLength(1);
  expect(result.events[0]).toMatchObject({ businessAction: "export", responseSize: 1000, statusCode: 200 });
});
