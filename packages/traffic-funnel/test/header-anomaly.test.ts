import { describe, expect, it } from "vitest";
import {
  type HeaderAnomalyFinding,
  type HeaderAnomalyResult,
  discoverHeaderAnomalies,
} from "../src/header-anomaly";
import type { FunnelRequest } from "../src/request";
import { CHROME, T0, request } from "./fixtures";

const LANGUAGES = ["es-AR,es;q=0.9", "en-US,en;q=0.8", "pt-BR,pt;q=0.9"];

function browserHeaders(visitor: number): Record<string, string> {
  return {
    host: "shop.example",
    "user-agent": CHROME,
    accept: "text/html,application/json;q=0.9",
    "accept-encoding": "gzip, br",
    "accept-language": LANGUAGES[visitor % LANGUAGES.length] ?? "en",
    "x-forwarded-for": `190.0.${visitor}.10`,
    "x-forwarded-proto": "https",
    "sec-fetch-mode": "navigate",
  };
}

/** 120 visitors: each loads the home page and posts a small form. */
function legitTraffic(
  extraHeaders: (visitor: number) => Record<string, string> = () => ({}),
): FunnelRequest[] {
  const out: FunnelRequest[] = [];
  for (let visitor = 0; visitor < 120; visitor++) {
    const ip = `190.0.${visitor}.10`;
    const at = T0 + visitor * 1000;
    const headers = { ...browserHeaders(visitor), ...extraHeaders(visitor) };
    out.push(request({ ip, timestamp: at, path: "/", bodySize: 0, headers }));
    out.push(
      request({
        ip,
        timestamp: at + 200,
        method: "POST",
        path: "/api/cart",
        contentType: "application/json",
        bodySize: 180 + (visitor % 7) * 20,
        headers: { ...headers, "content-type": "application/json", cookie: `sid=${visitor}`, referer: "/" },
      }),
    );
  }
  return out;
}

/** 8 requests from 2 IPs, 5 of them from the first, every other one answered with a 500. */
function resumeBurst(): FunnelRequest[] {
  const out: FunnelRequest[] = [];
  for (let attempt = 0; attempt < 8; attempt++) {
    const ip = attempt < 5 ? "45.9.1.7" : "45.9.1.8";
    out.push(
      request({
        ip,
        timestamp: T0 + 300_000 + attempt * 50,
        method: "POST",
        path: "/",
        status: attempt % 2 === 0 ? 500 : 200,
        contentType: "text/plain",
        bodySize: 48_000 + attempt * 1000,
        headers: { ...browserHeaders(attempt), "content-type": "text/plain", "next-resume": "1" },
      }),
    );
  }
  return out;
}

function findingsOf(result: HeaderAnomalyResult): HeaderAnomalyFinding[] {
  if (!result.ok) throw new Error(`expected findings, got ${result.error}`);
  return result.value.findings;
}

describe("header anomaly discovery", () => {
  it("finds a header that only a stealthy burst sends and proposes a shadow rule for it", () => {
    const result = discoverHeaderAnomalies([...legitTraffic(), ...resumeBurst()]);
    expect(result).toMatchObject({ ok: true, value: { totalRequests: 248, distinctIps: 122 } });
    const findings = findingsOf(result);
    expect(findings).toHaveLength(1);
    const finding = findings[0];
    expect(finding).toMatchObject({
      header: "next-resume",
      requestsWithHeader: 8,
      distinctIpsWithHeader: 2,
      concentration: 5 / 8,
      errorRate: 0.5,
      proposedRule: {
        id: "anomaly.header:next-resume",
        category: "anomalous-header",
        action: "flag",
        when: { header: "next-resume", present: true },
        bornShadow: true,
      },
    });
    expect(finding?.novelty).toBeCloseTo(120 / 122, 10);
    expect(finding?.novelty).toBeGreaterThan(0.95);
    expect(finding?.bodyRatio).toBeGreaterThan(1);
    // novelty × (0.25 + 0.25·5/8 + 0.30·1 + 0.20·0.5)
    expect(finding?.confidence).toBeCloseTo((120 / 122) * 0.80625, 10);
    expect(finding?.why).toContain("2 of 122 client IPs");
  });

  it("proposes block only when one IP drives every request, on oversized bodies that all break the app", () => {
    const burst = resumeBurst().map((entry) => ({ ...entry, ip: "45.9.1.7", status: 500 }));
    const [finding] = findingsOf(discoverHeaderAnomalies([...legitTraffic(), ...burst]));
    expect(finding?.confidence).toBeCloseTo(120 / 121, 10);
    expect(finding?.proposedRule).toMatchObject({ action: "block", bornShadow: true });
  });

  it("keeps a benign rare header at low confidence and never proposes to block it", () => {
    const requests = legitTraffic(
      (visitor): Record<string, string> =>
        visitor === 14 || visitor === 70 ? { "x-app-version": "4.2.0" } : {},
    );
    const [finding, ...rest] = findingsOf(discoverHeaderAnomalies(requests));
    expect(rest).toEqual([]);
    expect(finding).toMatchObject({ header: "x-app-version", distinctIpsWithHeader: 2, concentration: 0.5 });
    expect(finding?.bodyRatio).toBe(1);
    expect(finding?.errorRate).toBe(0);
    expect(finding?.confidence).toBeLessThan(0.5);
    expect(finding?.proposedRule.action).toBe("flag");
  });

  it("does not report a header that a visible share of clients sends", () => {
    const requests = legitTraffic(
      (visitor): Record<string, string> => (visitor % 10 === 0 ? { "x-app-version": "4.2.0" } : {}),
    );
    expect(findingsOf(discoverHeaderAnomalies(requests))).toEqual([]);
  });

  it("ranks the stronger anomaly first", () => {
    const requests = [
      ...legitTraffic(
        (visitor): Record<string, string> => (visitor === 11 ? { "x-app-version": "4.2.0" } : {}),
      ),
      ...resumeBurst(),
    ];
    expect(findingsOf(discoverHeaderAnomalies(requests)).map((finding) => finding.header)).toEqual([
      "next-resume",
      "x-app-version",
    ]);
  });

  it("never reports a standard header, however rare", () => {
    const requests = legitTraffic(
      (visitor): Record<string, string> => (visitor === 5 ? { range: "bytes=0-99", "sec-gpc": "1" } : {}),
    );
    const result = discoverHeaderAnomalies(requests, { minNovelty: 0 });
    expect(findingsOf(result)).toEqual([]);
  });

  it("ignores the headers the caller lists", () => {
    const requests = [...legitTraffic(), ...resumeBurst()];
    expect(findingsOf(discoverHeaderAnomalies(requests, { ignoreHeaders: ["Next-Resume"] }))).toEqual([]);
  });

  it("reports unknown body sizes and statuses as null instead of guessing", () => {
    const strip = (entry: FunnelRequest): FunnelRequest => ({
      timestamp: entry.timestamp,
      ip: entry.ip,
      method: entry.method,
      path: entry.path,
      headers: entry.headers,
    });
    const [finding] = findingsOf(discoverHeaderAnomalies([...legitTraffic(), ...resumeBurst()].map(strip)));
    expect(finding).toMatchObject({ header: "next-resume", bodyRatio: null, errorRate: null });
    expect(finding?.confidence).toBeCloseTo((120 / 122) * (0.25 + 0.25 * (5 / 8)), 10);
  });

  it("does not count clients whose headers are unknown as clients that omit the header", () => {
    const unknown = legitTraffic().map((entry) => ({ ...entry, ip: `10.${entry.ip}`, headers: undefined }));
    const result = discoverHeaderAnomalies([...unknown, ...legitTraffic(), ...resumeBurst()]);
    expect(result).toMatchObject({ ok: true, value: { totalRequests: 248, distinctIps: 122 } });
  });

  it("answers no_headers when no request carries headers", () => {
    const requests = legitTraffic().map((entry) => ({ ...entry, headers: undefined }));
    expect(discoverHeaderAnomalies(requests)).toEqual({ ok: false, error: "no_headers" });
    expect(discoverHeaderAnomalies([])).toEqual({ ok: false, error: "no_headers" });
  });

  it("answers insufficient_data below the minimum sample", () => {
    const requests = legitTraffic().slice(0, 49);
    expect(discoverHeaderAnomalies(requests)).toEqual({ ok: false, error: "insufficient_data" });
    expect(discoverHeaderAnomalies(requests, { minRequests: 49 })).toMatchObject({ ok: true });
    expect(discoverHeaderAnomalies(legitTraffic(), { minRequests: 500 })).toEqual({
      ok: false,
      error: "insufficient_data",
    });
  });
});
