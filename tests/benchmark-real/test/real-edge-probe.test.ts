import { createServer, type Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildBattery, classify, httpSend, renderReport, runArm } from "../src/real-edge-probe";

describe("classify", () => {
  it("reads a fence rule block from the own-action header", () => {
    expect(classify({ status: 403, headers: { "x-immune-action": "deny" } })).toEqual({ outcome: "edge-blocked", layer: "fence-rule" });
  });

  it("reads a managed-waf block from a cloudflare marker", () => {
    expect(classify({ status: 403, headers: { "cf-ray": "abc123" } })).toEqual({ outcome: "edge-blocked", layer: "managed-waf" });
    expect(classify({ status: 403, headers: { server: "cloudflare" } })).toEqual({ outcome: "edge-blocked", layer: "managed-waf" });
  });

  it("calls a 403 without a known marker an unknown edge block", () => {
    expect(classify({ status: 403, headers: {} })).toEqual({ outcome: "edge-blocked", layer: "unknown" });
  });

  it("treats any non-403 as reached-origin", () => {
    expect(classify({ status: 200, headers: {} })).toEqual({ outcome: "reached-origin", status: 200 });
    expect(classify({ status: 404, headers: {} })).toEqual({ outcome: "reached-origin", status: 404 });
    expect(classify({ status: 500, headers: {} })).toEqual({ outcome: "reached-origin", status: 500 });
  });
});

describe("buildBattery", () => {
  it("covers every signature category and the CVE", () => {
    const cats = new Set(buildBattery().map((a) => a.category));
    expect(cats).toContain("dotfile");
    expect(cats).toContain("path-traversal");
    expect(cats).toContain("sqli-query");
    expect(cats).toContain("xss-query");
    expect(cats).toContain("scanner-ua");
    expect(cats).toContain("cve-next-resume");
  });

  it("keeps the next-resume body small (never a DoS-sized payload)", () => {
    const cve = buildBattery().find((a) => a.id === "cve-next-resume");
    expect(cve?.body?.length).toBeLessThanOrEqual(4096);
    expect(cve?.headers?.["next-resume"]).toBe("1");
  });
});

describe("runArm against a local mock", () => {
  let server: Server;
  let base: string;

  beforeAll(async () => {
    // A mock edge that blocks dotfile probes with a cloudflare marker and lets everything else reach "origin".
    server = createServer((req, res) => {
      if (req.url?.startsWith("/.env") || req.url?.startsWith("/.git")) {
        res.writeHead(403, { "cf-ray": "mock" });
        res.end("blocked");
        return;
      }
      res.writeHead(200);
      res.end("ORIGIN-OK");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (addr === null || typeof addr === "string") throw new Error("no address");
    base = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("classifies real responses and accounts for every attack", async () => {
    const report = await runArm(base, httpSend, { ratePerSecond: 5 });
    expect(report.total).toBe(buildBattery().length);
    expect(report.edgeBlocked.total + report.reachedOrigin + report.errors).toBe(report.total);
    expect(report.edgeBlocked.byLayer["managed-waf"]).toBe(2); // the two dotfile probes
    expect(report.byCategory.dotfile?.edgeBlocked).toBe(2);
    expect(report.byCategory["cve-next-resume"]?.reachedOrigin).toBe(1);
    expect(renderReport(report)).toContain("Origin exposure:");
  });

  it("caps the rate at 5 rps", async () => {
    const started = Date.now();
    const report = await runArm(base, httpSend, { ratePerSecond: 999 });
    const elapsed = Date.now() - started;
    // 14 attacks at the 5 rps cap means ~13 gaps of 200ms.
    expect(elapsed).toBeGreaterThan((report.total - 1) * 150);
  });
});
