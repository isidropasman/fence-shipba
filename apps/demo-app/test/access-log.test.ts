import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { DRAIN_SIGNATURE_HEADER, verifyDrainSignature } from "@immune/log-drain/signature";
import { afterEach, describe, expect, it } from "vitest";
import { type AccessRecord, createLogShipper, LOG_DRAIN_SIGNATURE_HEADER, type LogShipper, signLogBatch } from "../src/access-log";
import { createApp } from "../src/app";

const SECRET = "drain-secret-for-tests-0123456789";
const closers: Array<() => Promise<void>> = [];
afterEach(async () => {
  for (const close of closers.splice(0)) await close();
});

function listen(server: Server): Promise<string> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      closers.push(() => new Promise<void>((done) => {
        server.closeAllConnections();
        server.close(() => done());
      }));
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
}

async function until(condition: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("condition not met in time");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

describe("access log middleware", () => {
  async function ledgerly() {
    const lines: string[] = [];
    const shipped: AccessRecord[] = [];
    let clock = 1_800_000_000_000;
    const now = () => {
      clock += 7;
      return clock;
    };
    const { app } = createApp({ variant: "unprotected", fixed: false, appVersion: "2.3.0", deploymentId: "test", accessLog: { write: (line) => lines.push(line), ship: (record) => shipped.push(record), now } });
    const base = await listen(createServer(app));
    return { base, lines, shipped };
  }

  it("takes the client address, country and request id from the Cloudflare headers", async () => {
    const { base, lines, shipped } = await ledgerly();
    const res = await fetch(`${base}/api/invoices?page=2&q=a%20b`, { headers: { "cf-connecting-ip": "203.0.113.77", "cf-ipcountry": "ar", "cf-ray": "8f1c2d3e4f5a6b7c-EZE", "user-agent": "ledgerly-test/1.0", authorization: "Bearer very-secret-token", cookie: "sid=very-secret-cookie" } });
    await until(() => shipped.length === 1);
    expect(shipped[0]).toEqual({ ts: 1_800_000_000_007, ip: "203.0.113.77", method: "GET", path: "/api/invoices", query: "page=2&q=a%20b", status: res.status, userAgent: "ledgerly-test/1.0", country: "AR", requestId: "8f1c2d3e4f5a6b7c-EZE", ms: 7 });
    expect(lines).toEqual([`${JSON.stringify(shipped[0])}\n`]);
    expect(lines[0]).not.toContain("very-secret");
  });

  it("falls back to the socket address and leaves out what it does not know", async () => {
    const { base, lines, shipped } = await ledgerly();
    const res = await fetch(`${base}/api/login`, { method: "POST", headers: { "content-type": "application/json", "cf-ipcountry": "XX", "user-agent": "" }, body: JSON.stringify({ email: "nobody@example.com", password: "very-secret-password" }) });
    await until(() => shipped.length === 1);
    expect(shipped[0]).toEqual({ ts: 1_800_000_000_007, ip: "127.0.0.1", method: "POST", path: "/api/login", status: res.status, ms: 7 });
    expect(lines[0]).not.toContain("very-secret");

    await fetch(`${base}/`, { headers: { "cf-ipcountry": "T1" } });
    await until(() => shipped.length === 2);
    expect(shipped[1]).toMatchObject({ ip: "127.0.0.1", path: "/" });
    expect(shipped[1]).not.toHaveProperty("country");
    expect(shipped[1]).not.toHaveProperty("query");
  });

  it("is off unless configured", async () => {
    const { app } = createApp({ variant: "unprotected", fixed: false, appVersion: "2.3.0", deploymentId: "test" });
    const base = await listen(createServer(app));
    expect((await fetch(`${base}/`)).status).toBe(200);
  });
});

interface Delivery {
  body: string;
  signature: string | undefined;
  contentType: string | undefined;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

/** A drain endpoint that answers each delivery with the next status in `statuses` (the last one repeats). */
async function drain(statuses: number[] = [202]) {
  const deliveries: Delivery[] = [];
  const url = await listen(
    createServer(async (req, res) => {
      const body = await readBody(req);
      const header = req.headers[DRAIN_SIGNATURE_HEADER];
      deliveries.push({ body, signature: typeof header === "string" ? header : undefined, contentType: req.headers["content-type"] });
      res.statusCode = statuses.length > 1 ? (statuses.shift() ?? 202) : (statuses[0] ?? 202);
      res.end("{}");
    }),
  );
  return { url: `${url}/v1/integrations/origin/log-drain/drn_test`, deliveries };
}

const record = (i: number): AccessRecord => ({ ts: 1_800_000_000_000 + i, ip: "203.0.113.5", method: "GET", path: `/p/${i}`, status: 200, ms: 1 });
const records = (delivery: Delivery | undefined): AccessRecord[] => (delivery?.body ?? "").split("\n").map((line) => JSON.parse(line) as AccessRecord);

function shipper(url: string, over: Partial<Parameters<typeof createLogShipper>[0]> = {}): { ship: LogShipper; errors: string[] } {
  const errors: string[] = [];
  const ship = createLogShipper({ url, secret: SECRET, flushIntervalMs: 60_000, writeError: (line) => errors.push(line), ...over });
  closers.push(() => ship.stop());
  return { ship, errors };
}

describe("log shipper", () => {
  it("signs with the header and algorithm the control plane verifies", () => {
    expect(LOG_DRAIN_SIGNATURE_HEADER).toBe(DRAIN_SIGNATURE_HEADER);
    const body = `${JSON.stringify(record(1))}\n${JSON.stringify(record(2))}`;
    expect(verifyDrainSignature(body, signLogBatch(body, SECRET), SECRET)).toEqual({ ok: true, value: true });
    expect(verifyDrainSignature(body, signLogBatch(body, "another-secret"), SECRET).ok).toBe(false);
  });

  it("sends a full batch at once, the rest on the timer, as signed NDJSON", async () => {
    const { url, deliveries } = await drain();
    const { ship, errors } = shipper(url, { flushIntervalMs: 40 });
    for (let i = 0; i < 203; i++) ship.push(record(i));
    await until(() => deliveries.length === 2);
    expect(records(deliveries[0]).map((r) => r.path)).toEqual(Array.from({ length: 200 }, (_, i) => `/p/${i}`));
    expect(records(deliveries[1]).map((r) => r.path)).toEqual(["/p/200", "/p/201", "/p/202"]);
    for (const delivery of deliveries) {
      expect(delivery.contentType).toBe("application/x-ndjson");
      expect(verifyDrainSignature(Buffer.from(delivery.body, "utf8"), delivery.signature, SECRET)).toEqual({ ok: true, value: true });
    }
    await until(() => ship.stats().shipped === 203);
    expect(ship.stats()).toEqual({ queued: 0, shipped: 203, dropped: 0, failures: 0 });
    expect(errors).toEqual([]);
  });

  it("keeps one request in flight and drains a backlog batch by batch on flush", async () => {
    const { url, deliveries } = await drain();
    const { ship } = shipper(url, { maxBatch: 10 });
    for (let i = 0; i < 35; i++) ship.push(record(i));
    await ship.flush();
    expect(deliveries.map((d) => records(d).length)).toEqual([10, 10, 10, 5]);
    expect(deliveries.flatMap((d) => records(d).map((r) => r.path))).toEqual(Array.from({ length: 35 }, (_, i) => `/p/${i}`));
    expect(ship.stats()).toMatchObject({ queued: 0, shipped: 35 });
  });

  it("keeps the records of a failed delivery, reports the failure once, and delivers them later", async () => {
    const { url, deliveries } = await drain([500, 503, 202]);
    const { ship, errors } = shipper(url);
    ship.push(record(1));
    ship.push(record(2));
    await ship.flush();
    await ship.flush();
    expect(ship.stats()).toEqual({ queued: 2, shipped: 0, dropped: 0, failures: 2 });
    expect(errors).toHaveLength(1);
    expect(JSON.parse(errors[0] ?? "")).toEqual({ msg: "log shipping failed", error: "HTTP 500", willRetry: true, queued: 2, dropped: 0 });

    ship.push(record(3));
    await ship.flush();
    expect(records(deliveries[2]).map((r) => r.path)).toEqual(["/p/1", "/p/2", "/p/3"]);
    expect(ship.stats()).toEqual({ queued: 0, shipped: 3, dropped: 0, failures: 2 });
  });

  it("survives an endpoint that is down or never answers, without throwing into the caller", async () => {
    const dead = createServer();
    const deadUrl = await listen(dead);
    await new Promise<void>((resolve) => dead.close(() => resolve()));
    const down = shipper(deadUrl);
    expect(() => down.ship.push(record(1))).not.toThrow();
    await expect(down.ship.flush()).resolves.toBeUndefined();
    expect(down.ship.stats()).toMatchObject({ queued: 1, shipped: 0, failures: 1 });
    expect(down.errors).toHaveLength(1);

    const hung = await listen(createServer(() => {}));
    const slow = shipper(hung, { timeoutMs: 50 });
    slow.ship.push(record(2));
    await slow.ship.flush();
    expect(slow.ship.stats()).toMatchObject({ queued: 1, failures: 1 });
    expect(JSON.parse(slow.errors[0] ?? "")).toMatchObject({ msg: "log shipping failed", willRetry: true });
  });

  it("drops the oldest records beyond the queue bound and a batch the drain refuses for good", async () => {
    const dead = createServer();
    const deadUrl = await listen(dead);
    await new Promise<void>((resolve) => dead.close(() => resolve()));
    const bounded = shipper(deadUrl, { maxQueue: 5, maxBatch: 100 });
    for (let i = 0; i < 8; i++) bounded.ship.push(record(i));
    expect(bounded.ship.stats()).toMatchObject({ queued: 5, dropped: 3 });
    await bounded.ship.flush();
    expect(bounded.ship.stats()).toMatchObject({ queued: 5, dropped: 3, failures: 1 });

    const { url, deliveries } = await drain([403]);
    const refused = shipper(url);
    refused.ship.push(record(1));
    await refused.ship.flush();
    expect(deliveries).toHaveLength(1);
    expect(refused.ship.stats()).toEqual({ queued: 0, shipped: 0, dropped: 1, failures: 1 });
    expect(JSON.parse(refused.errors[0] ?? "")).toMatchObject({ error: "HTTP 403", willRetry: false });
  });
});
