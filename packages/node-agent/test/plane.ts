import { mkdtemp, rm } from "node:fs/promises";
import { type Server, createServer } from "node:http";
import { join } from "node:path";
import type { BundledPolicy, PolicyBundle } from "@immune/policy-schema";
import { generateSigningKey, newNonce, signBundle } from "@immune/security";
import {
  type AgentHeartbeat,
  AgentHeartbeatSchema,
  type AgentRegisterRequest,
  AgentRegisterRequestSchema,
  type BundleAck,
  BundleAckSchema,
  type TelemetryBatch,
  TelemetryBatchSchema,
} from "@immune/shared-types";

export async function listen(server: Server) {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing address");
  return `http://127.0.0.1:${address.port}`;
}
export function close(server: Server) {
  return new Promise<void>((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });
}
export const quarantine: BundledPolicy = {
  id: "quarantine",
  revision: 1,
  title: "private",
  category: "endpoint-quarantine",
  mode: "enforce",
  priority: 500,
  onMissingContext: "no-match",
  scope: { routes: ["/restricted"] },
  action: { type: "quarantine" },
};
export async function plane() {
  const cacheDir = await mkdtemp(join(process.cwd(), ".immune-test-"));
  const state = {
    key: generateSigningKey(),
    acks: [] as BundleAck[],
    batches: [] as TelemetryBatch[],
    beats: [] as AgentHeartbeat[],
    registrations: [] as AgentRegisterRequest[],
    polls: [] as number[],
    errors: [] as unknown[],
    next: undefined as unknown,
    fail: false,
    failActiveAck: false,
    publish(revision: number, policies: BundledPolicy[], patch: Partial<PolicyBundle> = {}) {
      const now = Date.now();
      const bundle: PolicyBundle = {
        revision,
        policies,
        notBefore: now,
        issuedAt: now,
        expiresAt: now + 60000,
        applicationId: "app",
        tenantId: "tenant",
        minAgentVersion: "0.1.0",
        schemaVersion: 1,
        nonce: newNonce(),
        protectionPaused: false,
        ...patch,
      };
      const signed = signBundle(bundle, state.key);
      state.next = signed;
      return signed;
    },
  };
  const server = createServer(async (req, res) => {
    try {
      if (req.headers.authorization !== "Bearer test-key") throw new Error("Missing auth");
      const url = new URL(req.url ?? "", "http://localhost");
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body: unknown = raw ? JSON.parse(raw) : undefined;
      const key = state.key;
      switch (`${req.method} ${url.pathname}`) {
        case "POST /v1/agents/register":
          state.registrations.push(AgentRegisterRequestSchema.parse(body));
          res.end(
            JSON.stringify({
              tenantId: "tenant",
              agentId: "agent",
              trustedKeys: { [key.keyId]: { alg: key.alg, publicKeyPem: key.publicKeyPem } },
              pseudonymKey: "tenant-test",
              pollIntervalMs: 25,
              heartbeatMs: 50,
              telemetryFlushMs: 30,
            }),
          );
          return;
        case "GET /v1/policy-bundles/current":
          if (
            url.searchParams.get("applicationId") !== "app" ||
            url.searchParams.get("agentId") !== "agent" ||
            !url.searchParams.has("after")
          )
            throw new Error("Invalid poll");
          state.polls.push(Number(url.searchParams.get("after")));
          if (state.next !== undefined) {
            res.end(JSON.stringify(state.next));
            state.next = undefined;
            return;
          }
          break;
        case "POST /v1/policy-bundles/ack":
          state.acks.push(BundleAckSchema.parse(body));
          if (state.failActiveAck && state.acks.at(-1)?.status === "active") {
            state.failActiveAck = false;
            res.writeHead(503).end();
            return;
          }
          break;
        case "POST /v1/agents/heartbeat":
          state.beats.push(AgentHeartbeatSchema.parse(body));
          break;
        case "POST /v1/telemetry":
          state.batches.push(TelemetryBatchSchema.parse(body));
          res.writeHead(state.fail ? 503 : 202).end();
          return;
        default:
          throw new Error("Unexpected path");
      }
      res.writeHead(204).end();
    } catch (error) {
      state.errors.push(error);
      res.writeHead(400).end();
    }
  });
  const controlPlaneUrl = await listen(server);
  return {
    state,
    server,
    options: {
      controlPlaneUrl,
      apiKey: "test-key",
      applicationId: "app",
      cacheDir,
      autoInstrument: false,
      timeoutMs: 1000,
    },
    async cleanup() {
      await close(server);
      await rm(cacheDir, { recursive: true, force: true });
      if (state.errors.length) throw state.errors[0];
    },
  };
}
