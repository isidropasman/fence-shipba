import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseVercelLogDrain } from "@immune/log-drain/vercel";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parseLabDrain } from "../src/drain-log";
import { IP_BAN_RULE_ID, emptyRuleSet } from "../src/edge-rules";
import {
  EDGE_ACTION_HEADER,
  EDGE_REQUEST_ID_HEADER,
  type EdgeProxy,
  SIM_CLIENT_IP_HEADER,
  startEdgeProxy,
} from "../src/edge.local-adapter";
import { GENERIC_RULES } from "../src/generic-rules";
import { BROWSER, type FakeShop, startFakeShop } from "./fake-shop";

const PORT = 4705;

let directory: string;
let logPath: string;
let shop: FakeShop;
let proxy: EdgeProxy;

async function start(upstream: URL): Promise<EdgeProxy> {
  const started = await startEdgeProxy({ upstream, port: PORT, logPath, rules: emptyRuleSet(GENERIC_RULES) });
  if (!started.ok) throw new Error(`edge proxy did not start: ${JSON.stringify(started.error)}`);
  return started.value;
}

// Every test starts a new proxy on the same port. Without "connection: close", fetch would reuse a pooled
// socket that the previous proxy already destroyed.
function call(path: string, init: RequestInit & { ip?: string } = {}): Promise<Response> {
  return fetch(new URL(path, proxy.url), {
    ...init,
    headers: {
      "user-agent": BROWSER,
      connection: "close",
      [SIM_CLIENT_IP_HEADER]: init.ip ?? "10.20.0.5",
      ...init.headers,
    },
  });
}

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), "immune-edge-"));
  logPath = join(directory, "access.ndjson");
  shop = await startFakeShop();
  proxy = await start(shop.url);
});

afterEach(async () => {
  await proxy.close();
  await shop.close();
  rmSync(directory, { recursive: true, force: true });
});

describe("edge proxy (local adapter)", () => {
  it("listens on loopback only", () => {
    expect(proxy.url.hostname).toBe("127.0.0.1");
  });

  it("forwards a request and writes a record the Vercel drain parser accepts", async () => {
    const response = await call("/api/products?page=1");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ data: [] });
    const requestId = response.headers.get(EDGE_REQUEST_ID_HEADER);
    await proxy.close();

    const text = readFileSync(logPath, "utf8");
    const parsed = parseVercelLogDrain(text);
    if (!parsed.ok) throw new Error("drain did not parse");
    expect(parsed.value.skipped).toMatchObject({
      invalid: 0,
      nonRequest: 0,
      missingClientIp: 0,
      incomplete: 0,
    });
    expect(parsed.value.entries).toEqual([
      expect.objectContaining({
        ip: "10.20.0.5",
        method: "GET",
        path: "/api/products",
        status: 200,
        userAgent: BROWSER,
      }),
    ]);

    const lab = parseLabDrain(text);
    expect(lab.invalid).toBe(0);
    expect(lab.entries[0]?.requestId).toBe(requestId);
    expect(lab.entries[0]?.request.query).toBe("page=1");
    expect(lab.entries[0]?.deniedBy).toBeUndefined();
  });

  it("does not pass the simulated address header upstream", async () => {
    await call("/", { ip: "10.20.3.9" });
    expect(shop.seen).toHaveLength(1);
    expect(shop.seen[0]?.headers[SIM_CLIENT_IP_HEADER]).toBeUndefined();
    expect(shop.seen[0]?.headers["x-forwarded-for"]).toBe("10.20.3.9");
  });

  it("falls back to the socket address when the declared one is not an IP", async () => {
    await call("/", { ip: "not-an-ip" });
    await proxy.close();
    expect(parseLabDrain(readFileSync(logPath, "utf8")).entries[0]?.request.ip).toBe("127.0.0.1");
  });

  it("denies with 403 without reaching the application, and logs the rule", async () => {
    const response = await call(`/api/products?q=${encodeURIComponent("' or 1=1--")}`, { ip: "10.66.2.20" });
    expect(response.status).toBe(403);
    expect(response.headers.get(EDGE_ACTION_HEADER)).toBe("deny");
    expect(await response.json()).toEqual({ error: "request_blocked" });
    expect(shop.seen).toHaveLength(0);
    expect(proxy.stats).toMatchObject({ requests: 1, denied: 1 });
    await proxy.close();

    const entry = parseLabDrain(readFileSync(logPath, "utf8")).entries[0];
    expect(entry?.deniedBy).toBe("generic.sql-injection");
    expect(entry?.request.status).toBe(403);
  });

  it("inspects the request body", async () => {
    const response = await call("/api/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ user: "admin'--", password: "x" }),
    });
    expect(response.status).toBe(403);
    expect(shop.seen).toHaveLength(0);
  });

  it("forwards the body and records its shape", async () => {
    const body = JSON.stringify({ user: "u1", password: "nope" });
    const response = await call("/api/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    });
    expect(response.status).toBe(401);
    expect(shop.seen[0]?.body).toBe(body);
    await proxy.close();
    const entry = parseLabDrain(readFileSync(logPath, "utf8")).entries[0];
    expect(entry?.request).toMatchObject({
      contentType: "application/json",
      bodySize: body.length,
      status: 401,
    });
  });

  it("applies a rule added to the live rule set on the next request", async () => {
    expect((await call("/", { ip: "10.66.4.20" })).status).toBe(200);
    proxy.getRules().ipBans.set("10.66.4.20", Date.now() + 60_000);
    const banned = await call("/", { ip: "10.66.4.20" });
    expect(banned.status).toBe(403);
    expect((await call("/", { ip: "10.20.0.5" })).status).toBe(200);
    await proxy.close();
    const entries = parseLabDrain(readFileSync(logPath, "utf8")).entries;
    expect(entries.map((entry) => entry.deniedBy)).toEqual([undefined, IP_BAN_RULE_ID, undefined]);
  });

  it("answers 502 when the application is unreachable", async () => {
    await shop.close();
    const response = await call("/");
    expect(response.status).toBe(502);
    expect(proxy.stats.upstreamErrors).toBe(1);
  });
});

describe("edge proxy startup", () => {
  it("refuses an upstream that is not plain http", async () => {
    const started = await startEdgeProxy({
      upstream: new URL("https://127.0.0.1:4709"),
      port: 4709,
      logPath: join(tmpdir(), "immune-edge-unused.ndjson"),
      rules: emptyRuleSet(),
    });
    expect(started).toEqual({ ok: false, error: { code: "unsupported_upstream", protocol: "https:" } });
  });

  it("reports a port that is already taken", async () => {
    const directory = mkdtempSync(join(tmpdir(), "immune-edge-"));
    const shop = await startFakeShop();
    const options = {
      upstream: shop.url,
      port: 4707,
      logPath: join(directory, "a.ndjson"),
      rules: emptyRuleSet(),
    };
    const first = await startEdgeProxy(options);
    const second = await startEdgeProxy(options);
    expect(first.ok).toBe(true);
    expect(second).toMatchObject({ ok: false, error: { code: "listen_failed" } });
    if (first.ok) await first.value.close();
    await shop.close();
    rmSync(directory, { recursive: true, force: true });
  });
});
