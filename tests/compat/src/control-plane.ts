import { type Server, createServer } from "node:http";
import type { BundledPolicy, PolicyBundle } from "@immune/policy-schema";
import { generateSigningKey, newNonce, signBundle } from "@immune/security";
import {
  AgentHeartbeatSchema,
  type AgentRegisterRequest,
  AgentRegisterRequestSchema,
  type BundleAck,
  BundleAckSchema,
  type TelemetryBatch,
  TelemetryBatchSchema,
} from "@immune/shared-types";

export const API_KEY = "compat-key";
export const APPLICATION_ID = "compat-app";
const TENANT_ID = "compat-tenant";

export function quarantine(route: string): BundledPolicy {
  return {
    id: "compat-quarantine",
    revision: 1,
    title: "compat quarantine",
    category: "endpoint-quarantine",
    mode: "enforce",
    priority: 500,
    onMissingContext: "no-match",
    scope: { routes: [route] },
    action: { type: "quarantine" },
  };
}

export interface ControlPlane {
  url: string;
  registrations: AgentRegisterRequest[];
  acks: BundleAck[];
  batches: TelemetryBatch[];
  errors: string[];
  close(): Promise<void>;
}

function listen(server: Server) {
  return new Promise<number>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address && typeof address === "object") resolve(address.port);
      else reject(new Error("control plane has no address"));
    });
  });
}

export async function startControlPlane(policies: BundledPolicy[]): Promise<ControlPlane> {
  const key = generateSigningKey();
  const now = Date.now();
  const bundle: PolicyBundle = {
    revision: 1,
    policies,
    notBefore: now,
    issuedAt: now,
    expiresAt: now + 600_000,
    applicationId: APPLICATION_ID,
    tenantId: TENANT_ID,
    minAgentVersion: "0.1.0",
    schemaVersion: 1,
    nonce: newNonce(),
    protectionPaused: false,
  };
  const signed = signBundle(bundle, key);
  const plane: Omit<ControlPlane, "url" | "close"> = { registrations: [], acks: [], batches: [], errors: [] };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "", "http://localhost");
    const route = `${req.method} ${url.pathname}`;
    try {
      if (req.headers.authorization !== `Bearer ${API_KEY}`) throw new Error("missing or wrong API key");
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body: unknown = raw ? JSON.parse(raw) : undefined;
      switch (route) {
        case "POST /v1/agents/register":
          plane.registrations.push(AgentRegisterRequestSchema.parse(body));
          res.end(
            JSON.stringify({
              tenantId: TENANT_ID,
              agentId: "compat-agent",
              trustedKeys: { [key.keyId]: { alg: key.alg, publicKeyPem: key.publicKeyPem } },
              pseudonymKey: "compat-pseudonym",
              pollIntervalMs: 50,
              heartbeatMs: 200,
              telemetryFlushMs: 50,
            }),
          );
          return;
        case "GET /v1/policy-bundles/current":
          if (Number(url.searchParams.get("after")) < bundle.revision) {
            res.end(JSON.stringify(signed));
            return;
          }
          break;
        case "POST /v1/policy-bundles/ack":
          plane.acks.push(BundleAckSchema.parse(body));
          break;
        case "POST /v1/agents/heartbeat":
          AgentHeartbeatSchema.parse(body);
          break;
        case "POST /v1/telemetry":
          plane.batches.push(TelemetryBatchSchema.parse(body));
          res.writeHead(202).end();
          return;
        default:
          throw new Error("unexpected endpoint");
      }
      res.writeHead(204).end();
    } catch (error) {
      plane.errors.push(`${route}: ${error instanceof Error ? error.message : String(error)}`);
      res.writeHead(400).end();
    }
  });
  const port = await listen(server);
  return {
    ...plane,
    url: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
