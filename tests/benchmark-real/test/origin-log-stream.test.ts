import type { FunnelRequest } from "@immune/traffic-funnel/request";
import { describe, expect, it } from "vitest";
import { generateOriginLogStream } from "../src/origin-log-stream";

const STANDARD_HEADERS = new Set([
  "host",
  "user-agent",
  "accept",
  "accept-encoding",
  "accept-language",
  "content-type",
  "content-length",
]);

function median(values: number[]): number {
  const sorted = [...values].sort((left, right) => left - right);
  const middle = Math.floor(sorted.length / 2);
  const upper = sorted[middle] ?? 0;
  return sorted.length % 2 === 1 ? upper : ((sorted[middle - 1] ?? 0) + upper) / 2;
}

function carries(request: FunnelRequest, header: string): boolean {
  return request.headers !== undefined && header in request.headers;
}

function distinctIps(requests: FunnelRequest[]): Set<string> {
  return new Set(requests.map((request) => request.ip));
}

describe("generateOriginLogStream", () => {
  it("is deterministic per seed", () => {
    expect(generateOriginLogStream({ seed: 7 })).toEqual(generateOriginLogStream({ seed: 7 }));
    expect(generateOriginLogStream()).toEqual(generateOriginLogStream({ seed: 1 }));
    expect(generateOriginLogStream({ seed: 7 })).not.toEqual(generateOriginLogStream({ seed: 8 }));
  });

  it("puts the attack header on exactly the burst, from exactly the attack IPs", () => {
    const stream = generateOriginLogStream();
    const flagged = stream.requests.filter((request) => carries(request, stream.attackHeader));
    const legit = stream.requests.filter((request) => !carries(request, stream.attackHeader));

    expect(stream.attackHeader).toBe("next-resume");
    expect(stream.requests).toHaveLength(408);
    expect(flagged).toHaveLength(8);
    expect(distinctIps(flagged)).toEqual(new Set(stream.attackIps));
    expect(stream.attackIps).toHaveLength(2);
    expect(distinctIps(legit).size).toBe(120);
    for (const ip of stream.attackIps) expect(distinctIps(legit).has(ip)).toBe(false);

    for (const request of flagged) {
      expect(request.method).toBe("POST");
      expect(request.path).toBe("/");
      expect(request.headers?.[stream.attackHeader]).toBe("1");
    }
    for (const request of legit) {
      for (const name of Object.keys(request.headers ?? {})) expect(STANDARD_HEADERS.has(name)).toBe(true);
    }
  });

  it("honours custom sizes", () => {
    const stream = generateOriginLogStream({
      seed: 3,
      legitRequests: 90,
      legitClientIps: 30,
      attackRequests: 5,
      attackClientIps: 3,
    });
    const flagged = stream.requests.filter((request) => carries(request, stream.attackHeader));

    expect(stream.requests).toHaveLength(95);
    expect(flagged).toHaveLength(5);
    expect(distinctIps(flagged).size).toBe(3);
    expect(distinctIps(stream.requests).size).toBe(33);
  });

  it("makes the header statistically novel across clients", () => {
    const stream = generateOriginLogStream();
    const withHeader = distinctIps(stream.requests.filter((request) => carries(request, stream.attackHeader)));

    expect(withHeader.size / distinctIps(stream.requests).size).toBeLessThan(0.05);
  });

  it("gives header-carrying requests a far larger body than the baseline", () => {
    const stream = generateOriginLogStream();
    const sizeOf = (request: FunnelRequest): number => request.bodySize ?? 0;
    const flagged = stream.requests.filter((request) => carries(request, stream.attackHeader));
    const legitPosts = stream.requests.filter(
      (request) => request.method === "POST" && !carries(request, stream.attackHeader),
    );
    const flaggedMedian = median(flagged.map(sizeOf));

    expect(legitPosts.length).toBeGreaterThan(0);
    // Most traffic is GET with an empty body, so the overall median is 0; floor it at 1 byte to keep the ratio finite.
    expect(flaggedMedian / Math.max(median(stream.requests.map(sizeOf)), 1)).toBeGreaterThan(10);
    expect(flaggedMedian / median(legitPosts.map(sizeOf))).toBeGreaterThan(10);
    expect(flagged.some((request) => request.status === 500)).toBe(true);
  });

  it("is chronological, with the burst packed into a short sub-window", () => {
    const stream = generateOriginLogStream();
    const timestamps = stream.requests.map((request) => request.timestamp);
    const burst = stream.requests
      .filter((request) => carries(request, stream.attackHeader))
      .map((request) => request.timestamp);

    expect(timestamps).toEqual([...timestamps].sort((left, right) => left - right));
    expect(Math.max(...burst) - Math.min(...burst)).toBeLessThan(20_000);
    expect(Math.max(...timestamps) - Math.min(...timestamps)).toBeGreaterThan(4 * 60_000);
  });
});
