import { createHmac } from "node:crypto";
import type { Request, RequestHandler } from "express";

/** One request in the origin access log wire format (docs/integrations/README.md, "Origin access log"). */
export interface AccessRecord {
  ts: number;
  ip: string;
  method: string;
  path: string;
  query?: string;
  status: number;
  userAgent?: string;
  country?: string;
  requestId?: string;
  /** Duration, for the terminal. The control plane does not read it. */
  ms: number;
}

export interface AccessLogOptions {
  write?: (line: string) => void;
  ship?: (record: AccessRecord) => void;
  now?: () => number;
}

const MAX_USER_AGENT_LENGTH = 512;
const COUNTRY = /^[A-Za-z]{2}$/;
/** Cloudflare's placeholders for "unknown" and "Tor": not countries. */
const NO_COUNTRY = new Set(["XX", "T1"]);

function header(req: Request, name: string): string | undefined {
  const value = req.headers[name];
  const first = Array.isArray(value) ? value[0] : value;
  const trimmed = first?.trim();
  return trimmed ? trimmed : undefined;
}

function clientIp(req: Request): string {
  // The server binds to 127.0.0.1 and is only reachable through the local cloudflared tunnel, so this
  // header is set by Cloudflare and not by the client. Exposed directly, it would be attacker-controlled.
  return header(req, "cf-connecting-ip") ?? (req.socket.remoteAddress ?? "").replace(/^::ffff:/i, "");
}

export function accessLog(options: AccessLogOptions = {}): RequestHandler {
  const now = options.now ?? Date.now;
  const write = options.write ?? ((line: string) => void process.stdout.write(line));
  return (req, res, next) => {
    const ts = now();
    res.on("finish", () => {
      const cut = req.originalUrl.indexOf("?");
      const record: AccessRecord = { ts, ip: clientIp(req), method: req.method, path: cut === -1 ? req.originalUrl : req.originalUrl.slice(0, cut), status: res.statusCode, ms: now() - ts };
      const query = cut === -1 ? "" : req.originalUrl.slice(cut + 1);
      if (query.length > 0) record.query = query;
      const userAgent = header(req, "user-agent");
      if (userAgent) record.userAgent = userAgent.slice(0, MAX_USER_AGENT_LENGTH);
      const country = header(req, "cf-ipcountry")?.toUpperCase();
      if (country && COUNTRY.test(country) && !NO_COUNTRY.has(country)) record.country = country;
      const requestId = header(req, "cf-ray");
      if (requestId) record.requestId = requestId;
      write(`${JSON.stringify(record)}\n`);
      options.ship?.(record);
    });
    next();
  };
}

/** The header and algorithm the control plane verifies (packages/log-drain/src/signature.ts): hex HMAC-SHA1 of the raw body. */
export const LOG_DRAIN_SIGNATURE_HEADER = "x-vercel-signature";

export function signLogBatch(body: string, secret: string): string {
  return createHmac("sha1", secret).update(body).digest("hex");
}

export interface LogShipperOptions {
  url: string;
  secret: string;
  flushIntervalMs?: number;
  maxBatch?: number;
  maxQueue?: number;
  timeoutMs?: number;
  failureLogIntervalMs?: number;
  writeError?: (line: string) => void;
}

export interface LogShipperStats {
  queued: number;
  shipped: number;
  /** Records given up on: pushed out of a full queue, or in a batch the drain refused for good. */
  dropped: number;
  failures: number;
}

export interface LogShipper {
  push(record: AccessRecord): void;
  /** Sends what is queued, batch by batch, and stops at the first failure. Never rejects. */
  flush(): Promise<void>;
  /** Stops the timer and flushes once more. */
  stop(): Promise<void>;
  stats(): LogShipperStats;
}

type SendOutcome = { ok: true } | { ok: false; error: string; retry: boolean };

export function createLogShipper(options: LogShipperOptions): LogShipper {
  const maxBatch = options.maxBatch ?? 200;
  const maxQueue = options.maxQueue ?? 5000;
  const timeoutMs = options.timeoutMs ?? 5000;
  const failureLogIntervalMs = options.failureLogIntervalMs ?? 10_000;
  const writeError = options.writeError ?? ((line: string) => void process.stderr.write(line));
  const queue: AccessRecord[] = [];
  const stats = { shipped: 0, dropped: 0, failures: 0 };
  let inFlight: Promise<boolean> | null = null;
  let lastFailureLog = Number.NEGATIVE_INFINITY;

  const trim = (): void => {
    const excess = queue.length - maxQueue;
    if (excess <= 0) return;
    queue.splice(0, excess);
    stats.dropped += excess;
  };

  async function post(body: string): Promise<SendOutcome> {
    try {
      const res = await fetch(options.url, { method: "POST", headers: { "content-type": "application/x-ndjson", [LOG_DRAIN_SIGNATURE_HEADER]: signLogBatch(body, options.secret) }, body, signal: AbortSignal.timeout(timeoutMs) });
      await res.body?.cancel();
      if (res.ok) return { ok: true };
      // A refused signature, an unknown drain or a malformed batch stays refused; only overload and server errors are worth resending.
      return { ok: false, error: `HTTP ${res.status}`, retry: res.status === 429 || res.status >= 500 };
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error), retry: true };
    }
  }

  async function sendBatch(): Promise<boolean> {
    const batch = queue.splice(0, maxBatch);
    if (batch.length === 0) return true;
    const outcome = await post(batch.map((record) => JSON.stringify(record)).join("\n"));
    if (outcome.ok) {
      stats.shipped += batch.length;
      return true;
    }
    stats.failures++;
    if (outcome.retry) {
      queue.unshift(...batch);
      trim();
    } else {
      stats.dropped += batch.length;
    }
    const at = Date.now();
    if (at - lastFailureLog >= failureLogIntervalMs) {
      lastFailureLog = at;
      writeError(`${JSON.stringify({ msg: "log shipping failed", error: outcome.error, willRetry: outcome.retry, queued: queue.length, dropped: stats.dropped })}\n`);
    }
    return false;
  }

  function kick(): Promise<boolean> {
    inFlight ??= sendBatch().then((sent) => {
      inFlight = null;
      if (sent && queue.length >= maxBatch) void kick();
      return sent;
    });
    return inFlight;
  }

  async function flush(): Promise<void> {
    while (queue.length > 0 || inFlight) {
      if (!(await kick())) return;
    }
  }

  const timer = setInterval(() => {
    if (queue.length > 0) void kick();
  }, options.flushIntervalMs ?? 1000);
  timer.unref();

  return {
    push(record) {
      queue.push(record);
      trim();
      if (queue.length >= maxBatch) void kick();
    },
    flush,
    async stop() {
      clearInterval(timer);
      await flush();
    },
    stats: () => ({ queued: queue.length, ...stats }),
  };
}
