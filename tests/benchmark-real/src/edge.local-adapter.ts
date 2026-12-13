import { randomUUID } from "node:crypto";
import { type WriteStream, createWriteStream } from "node:fs";
import {
  Agent,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type Server,
  type ServerResponse,
  createServer,
  request as httpRequest,
} from "node:http";
import { parseIp } from "@immune/log-drain/ip";
import { type EdgeDecision, type EdgeRuleSet, evaluateEdge } from "./edge-rules";
import type { Result } from "./result";

/**
 * LOCAL ADAPTER — a laboratory stand-in for the customer's edge firewall (Vercel Firewall, Cloudflare).
 * It is not a product component and must never face a network: it only listens on loopback.
 *
 * It does the two things the benchmark needs from an edge: apply a rule set (deny → 403) and emit one
 * access record per request in the Vercel Log Drain NDJSON format, so the records go through the same
 * `@immune/log-drain` parser a real drain would.
 *
 * Client IP: every request of the benchmark leaves from this machine, so the socket address is always
 * 127.0.0.1 and per-origin behaviour could not be exercised. The traffic generator therefore declares a
 * simulated client address in `x-sim-client-ip`, and this adapter trusts it. A real edge must never take
 * the client address from a header the client controls; that trust exists here and nowhere else.
 */
export const SIM_CLIENT_IP_HEADER = "x-sim-client-ip";
export const EDGE_REQUEST_ID_HEADER = "x-edge-request-id";
export const EDGE_ACTION_HEADER = "x-edge-action";

const LOOPBACK = "127.0.0.1";
const MAX_BODY_BYTES = 1024 * 1024;
const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  SIM_CLIENT_IP_HEADER,
]);

export interface EdgeProxyOptions {
  /** http:// only. */
  upstream: URL;
  port: number;
  /** NDJSON file the access records are appended to. */
  logPath: string;
  rules: EdgeRuleSet;
}

export interface EdgeProxyStats {
  requests: number;
  denied: number;
  upstreamErrors: number;
  logWriteErrors: number;
}

export interface EdgeProxy {
  url: URL;
  stats: EdgeProxyStats;
  /** The object is used as is: mutating it (adding a ban) takes effect on the next request. */
  setRules(rules: EdgeRuleSet): void;
  getRules(): EdgeRuleSet;
  close(): Promise<void>;
}

export type EdgeProxyError =
  | { code: "unsupported_upstream"; protocol: string }
  | { code: "listen_failed"; message: string };

interface AccessRecord {
  requestId: string;
  startedAt: number;
  clientIp: string;
  method: string;
  target: string;
  userAgent: string;
  contentType: string | undefined;
  bodyBytes: number;
  status: number;
  decision: EdgeDecision;
}

function header(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

function singleValuedHeaders(request: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(request.headers)) {
    const first = Array.isArray(value) ? value[0] : value;
    if (first !== undefined) out[name] = first;
  }
  return out;
}

function readBody(request: IncomingMessage): Promise<Buffer | "too_large"> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) tooLarge = true;
      else chunks.push(chunk);
    });
    request.on("end", () => resolve(tooLarge ? "too_large" : Buffer.concat(chunks)));
    request.on("error", () => resolve(Buffer.concat(chunks)));
  });
}

function drainLine(record: AccessRecord, host: string): string {
  const pathOnly = record.target.split("?")[0] ?? record.target;
  const denied = record.decision.action === "deny";
  return `${JSON.stringify({
    id: record.requestId,
    deploymentId: "dpl_local_lab",
    projectId: "prj_local_lab",
    source: denied ? "firewall" : "external",
    host,
    timestamp: record.startedAt,
    path: pathOnly,
    statusCode: record.status,
    requestId: record.requestId,
    proxy: {
      timestamp: record.startedAt,
      method: record.method,
      host,
      path: record.target,
      userAgent: [record.userAgent],
      region: "local",
      statusCode: record.status,
      clientIp: record.clientIp,
      scheme: "http",
      vercelId: record.requestId,
      ...(record.decision.action === "deny" ? { wafAction: "deny", wafRuleId: record.decision.ruleId } : {}),
    },
    // Not part of a Vercel drain record: request shape only an inline proxy can see.
    labExtension: { requestContentType: record.contentType, requestBodyBytes: record.bodyBytes },
  })}\n`;
}

export function startEdgeProxy(options: EdgeProxyOptions): Promise<Result<EdgeProxy, EdgeProxyError>> {
  if (options.upstream.protocol !== "http:") {
    return Promise.resolve({
      ok: false,
      error: { code: "unsupported_upstream", protocol: options.upstream.protocol },
    });
  }
  let rules = options.rules;
  const stats: EdgeProxyStats = { requests: 0, denied: 0, upstreamErrors: 0, logWriteErrors: 0 };
  const agent = new Agent({ keepAlive: true, maxSockets: 128 });
  const log: WriteStream = createWriteStream(options.logPath, { flags: "a" });
  log.on("error", () => {
    stats.logWriteErrors += 1;
  });
  const host = `${LOOPBACK}:${options.port}`;

  const finish = (record: AccessRecord): void => {
    log.write(drainLine(record, host));
  };

  const handle = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    stats.requests += 1;
    const startedAt = Date.now();
    const requestId = randomUUID();
    const body = await readBody(request);
    const declaredIp = header(request, SIM_CLIENT_IP_HEADER);
    const clientIp =
      declaredIp !== undefined && parseIp(declaredIp) !== undefined
        ? declaredIp
        : (request.socket.remoteAddress ?? LOOPBACK).replace(/^::ffff:/, "");
    const target = request.url ?? "/";
    const queryStart = target.indexOf("?");
    const record: AccessRecord = {
      requestId,
      startedAt,
      clientIp,
      method: request.method ?? "GET",
      target,
      userAgent: header(request, "user-agent") ?? "",
      contentType: header(request, "content-type"),
      bodyBytes: body === "too_large" ? MAX_BODY_BYTES : body.length,
      status: 0,
      decision: { action: "pass" },
    };
    response.setHeader(EDGE_REQUEST_ID_HEADER, requestId);

    if (body === "too_large") {
      record.status = 413;
      response.writeHead(413, { "content-type": "application/json" }).end('{"error":"payload_too_large"}');
      finish(record);
      return;
    }

    record.decision = evaluateEdge(rules, {
      now: startedAt,
      ip: clientIp,
      method: record.method,
      path: queryStart === -1 ? target : target.slice(0, queryStart),
      query: queryStart === -1 ? "" : target.slice(queryStart + 1),
      userAgent: record.userAgent,
      body: body.toString("utf8"),
      headers: singleValuedHeaders(request),
    });
    if (record.decision.action === "deny") {
      stats.denied += 1;
      record.status = 403;
      response
        .writeHead(403, { "content-type": "application/json", [EDGE_ACTION_HEADER]: "deny" })
        .end('{"error":"request_blocked"}');
      finish(record);
      return;
    }

    const headers: OutgoingHttpHeaders = { "x-forwarded-for": clientIp, "content-length": body.length };
    for (const [name, value] of Object.entries(request.headers)) {
      if (!HOP_BY_HOP.has(name) && value !== undefined) headers[name] = value;
    }
    const upstreamRequest = httpRequest(
      {
        agent,
        hostname: options.upstream.hostname,
        port: options.upstream.port,
        method: record.method,
        path: target,
        headers,
      },
      (upstreamResponse) => {
        record.status = upstreamResponse.statusCode ?? 502;
        const responseHeaders: OutgoingHttpHeaders = {};
        for (const [name, value] of Object.entries(upstreamResponse.headers)) {
          if (name !== "connection" && name !== "keep-alive" && value !== undefined)
            responseHeaders[name] = value;
        }
        response.writeHead(record.status, responseHeaders);
        upstreamResponse.pipe(response);
        upstreamResponse.on("end", () => finish(record));
        upstreamResponse.on("error", () => {
          stats.upstreamErrors += 1;
          response.destroy();
          finish(record);
        });
      },
    );
    upstreamRequest.on("error", () => {
      stats.upstreamErrors += 1;
      if (response.headersSent) {
        response.destroy();
        return;
      }
      record.status = 502;
      response.writeHead(502, { "content-type": "application/json" }).end('{"error":"upstream_unreachable"}');
      finish(record);
    });
    upstreamRequest.end(body);
  };

  const server: Server = createServer((request, response) => {
    void handle(request, response);
  });

  return new Promise((resolve) => {
    server.once("error", (error) => {
      resolve({ ok: false, error: { code: "listen_failed", message: error.message } });
    });
    server.listen(options.port, LOOPBACK, () => {
      resolve({
        ok: true,
        value: {
          url: new URL(`http://${host}`),
          stats,
          setRules(next) {
            rules = next;
          },
          getRules: () => rules,
          close: () =>
            new Promise<void>((done) => {
              server.closeAllConnections();
              server.close(() => {
                agent.destroy();
                log.end(() => done());
              });
            }),
        },
      });
    });
  });
}
