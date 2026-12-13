import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { ControlPlaneClient } from "./control-plane";
import { log } from "./log";
import { createImmuneMcpServer } from "./server";

export interface HttpServerOptions {
  controlPlaneUrl: string;
  fetch?: typeof fetch;
  maxBodyBytes?: number;
}

const MCP_TOKEN = /^Bearer (immune_mcp_[A-Za-z0-9_-]{16,256})$/;

const json = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void => {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
};

const rpcError = (res: ServerResponse, status: number, message: string, headers: Record<string, string> = {}): void =>
  json(res, status, { jsonrpc: "2.0", error: { code: -32000, message }, id: null }, headers);

async function readBody(req: IncomingMessage, maxBytes: number): Promise<{ ok: true; value: unknown } | { ok: false; status: number; message: string }> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    size += buf.length;
    if (size > maxBytes) return { ok: false, status: 413, message: "Request body too large" };
    chunks.push(buf);
  }
  try {
    return { ok: true, value: JSON.parse(Buffer.concat(chunks).toString("utf8")) };
  } catch {
    return { ok: false, status: 400, message: "Body is not valid JSON" };
  }
}

/**
 * Stateless Streamable HTTP: every POST /mcp builds a server bound to the bearer token of that request, so nothing
 * (session, cache, credential) is shared between callers. The process itself holds no control-plane credential.
 */
export function createMcpHttpServer(options: HttpServerOptions): Server {
  const maxBodyBytes = options.maxBodyBytes ?? 1024 * 1024;
  return createServer((req, res) => {
    void handle(req, res).catch(() => {
      if (!res.headersSent) rpcError(res, 500, "Internal error");
      else res.end();
    });
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const path = new URL(req.url ?? "/", "http://mcp.local").pathname;
    if (path === "/healthz" && req.method === "GET") return json(res, 200, { status: "ok" });
    if (path !== "/mcp") return json(res, 404, { error: "not_found" });
    if (req.method !== "POST") return rpcError(res, 405, "Method not allowed: this server is stateless, use POST.", { allow: "POST" });

    const match = MCP_TOKEN.exec(req.headers.authorization ?? "");
    const challenge = { "www-authenticate": 'Bearer realm="immune-mcp"' };
    if (!match?.[1]) return rpcError(res, 401, "Missing or malformed MCP token. Send 'Authorization: Bearer immune_mcp_…'.", challenge);
    const token = match[1];

    const identity = await new ControlPlaneClient({ baseUrl: options.controlPlaneUrl, token, fetch: options.fetch }).whoami();
    if (!identity.ok) {
      if (identity.error.code === "unauthorized") return rpcError(res, 401, "MCP token rejected.", challenge);
      return rpcError(res, 503, "Immune control plane unavailable.");
    }
    if (identity.value.kind !== "mcp") return rpcError(res, 401, "Only MCP tokens are accepted here.", challenge);

    const body = await readBody(req, maxBodyBytes);
    if (!body.ok) return rpcError(res, body.status, body.message);

    const server = createImmuneMcpServer({ baseUrl: options.controlPlaneUrl, token, fetch: options.fetch });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on("close", () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, body.value);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.IMMUNE_MCP_PORT ?? 4300);
  const host = process.env.IMMUNE_MCP_HOST ?? "127.0.0.1";
  const controlPlaneUrl = process.env.IMMUNE_CONTROL_PLANE_URL ?? "http://localhost:4100";
  createMcpHttpServer({ controlPlaneUrl }).listen(port, host, () => log("info", "immune mcp server listening", { url: `http://${host}:${port}/mcp`, controlPlane: controlPlaneUrl }));
}
