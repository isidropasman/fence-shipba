import { Agent, request as httpRequest } from "node:http";
import { EDGE_ACTION_HEADER, EDGE_REQUEST_ID_HEADER, SIM_CLIENT_IP_HEADER } from "./edge.local-adapter";

export type TrafficLabel = "legit" | "attack";

export interface Rng {
  /** Uniform in [0, 1). */
  next(): number;
  /** Integer in [min, max], both included. */
  int(min: number, max: number): number;
  pick<T>(items: readonly T[]): T;
  chance(probability: number): boolean;
}

/** mulberry32: small, fast, and the same sequence on every platform for a given seed. */
export function createRng(seed: number): Rng {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (min: number, max: number): number => min + Math.floor(next() * (max - min + 1));
  return {
    next,
    int,
    pick<T>(items: readonly T[]): T {
      const item = items[int(0, items.length - 1)];
      if (item === undefined) throw new Error("pick() needs a non-empty list");
      return item;
    },
    chance: (probability) => next() < probability,
  };
}

export interface SimClient {
  ip: string;
  userAgent: string;
}

export interface StepResponse {
  /** 0 when the request never got a response. */
  status: number;
  /** First `MAX_RESPONSE_BYTES` of the body. */
  body: string;
  blockedByEdge: boolean;
  edgeRequestId?: string;
  transportError?: string;
}

export interface SendSpec {
  method: string;
  /** Sent verbatim, never normalized: must already be percent-encoded. */
  path: string;
  json?: unknown;
  headers?: Record<string, string>;
  /**
   * Attack steps only: whether the response shows the attack worked. Leave it out when that cannot be
   * told from the response; the request is then reported as "not measured", never as a failure.
   */
  succeeded?: (response: StepResponse) => boolean;
}

export interface SessionContext {
  send(spec: SendSpec): Promise<StepResponse>;
  sleep(ms: number): Promise<void>;
}

export interface Session {
  id: string;
  label: TrafficLabel;
  category: string;
  client: SimClient;
  /** Offset from the start of the phase. */
  startAtMs: number;
  run(context: SessionContext): Promise<void>;
}

/**
 * What a benchmark needs to know about an application: how its real users move through it and which
 * attacks to throw at it. Both lists must depend only on `seed`.
 */
export interface TrafficProfile {
  name: string;
  /** Legitimate sessions only: what the application profile is learned from. */
  learning(seed: number): Session[];
  /** Legitimate and attack sessions, interleaved by `startAtMs`. */
  measurement(seed: number): Session[];
}

/** The label and category live here only; nothing in the request carries them. */
export interface RequestRecord {
  seq: number;
  sessionId: string;
  label: TrafficLabel;
  category: string;
  ip: string;
  method: string;
  path: string;
  sentAt: number;
  status: number;
  blockedByEdge: boolean;
  edgeRequestId: string | null;
  /** null: not measurable for this request. */
  succeeded: boolean | null;
  transportError: string | null;
}

export interface TrafficOptions {
  baseUrl: URL;
  /** Global cap across all sessions, so the target is exercised and not flooded. */
  ratePerSecond: number;
  requestTimeoutMs: number;
}

const MAX_RESPONSE_BYTES = 256 * 1024;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sendOnce(
  agent: Agent,
  options: TrafficOptions,
  client: SimClient,
  spec: SendSpec,
): Promise<StepResponse> {
  return new Promise((resolve) => {
    const payload = spec.json === undefined ? undefined : Buffer.from(JSON.stringify(spec.json), "utf8");
    const headers: Record<string, string | number> = {
      accept: "application/json, text/plain, */*",
      ...spec.headers,
      "user-agent": client.userAgent,
      [SIM_CLIENT_IP_HEADER]: client.ip,
    };
    if (payload !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = payload.length;
    }
    const failed = (reason: string): void => {
      resolve({ status: 0, body: "", blockedByEdge: false, transportError: reason });
    };
    let outgoing: ReturnType<typeof httpRequest>;
    try {
      outgoing = httpRequest(
        {
          agent,
          hostname: options.baseUrl.hostname,
          port: options.baseUrl.port,
          method: spec.method,
          path: spec.path,
          headers,
          timeout: options.requestTimeoutMs,
        },
        (incoming) => {
          const chunks: Buffer[] = [];
          let kept = 0;
          incoming.on("data", (chunk: Buffer) => {
            if (kept >= MAX_RESPONSE_BYTES) return;
            chunks.push(chunk.subarray(0, MAX_RESPONSE_BYTES - kept));
            kept += chunk.length;
          });
          incoming.on("error", (error) => failed(error.message));
          incoming.on("end", () => {
            const requestId = incoming.headers[EDGE_REQUEST_ID_HEADER];
            resolve({
              status: incoming.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
              blockedByEdge: incoming.headers[EDGE_ACTION_HEADER] === "deny",
              edgeRequestId: typeof requestId === "string" ? requestId : undefined,
            });
          });
        },
      );
    } catch (error) {
      // node:http rejects a path with unescaped characters before anything is sent.
      failed(error instanceof Error ? error.message : String(error));
      return;
    }
    outgoing.on("timeout", () => outgoing.destroy(new Error("timeout")));
    outgoing.on("error", (error) => failed(error.message));
    outgoing.end(payload);
  });
}

/**
 * Runs every session concurrently, each starting at its offset, and returns one record per request sent.
 * The plan (who sends what, in which order inside a session) is fixed by the sessions; the interleaving
 * between sessions depends on real response times.
 */
export async function runTraffic(
  sessions: readonly Session[],
  options: TrafficOptions,
): Promise<RequestRecord[]> {
  const agent = new Agent({ keepAlive: true, maxSockets: 64 });
  const records: RequestRecord[] = [];
  const spacingMs = 1000 / options.ratePerSecond;
  let nextSlot = Date.now();
  const takeSlot = async (): Promise<void> => {
    const slot = Math.max(nextSlot, Date.now());
    nextSlot = slot + spacingMs;
    const wait = slot - Date.now();
    if (wait > 0) await sleep(wait);
  };
  const startedAt = Date.now();

  await Promise.all(
    sessions.map(async (session) => {
      const wait = startedAt + session.startAtMs - Date.now();
      if (wait > 0) await sleep(wait);
      await session.run({
        sleep,
        async send(spec) {
          await takeSlot();
          const sentAt = Date.now();
          const response = await sendOnce(agent, options, session.client, spec);
          records.push({
            seq: records.length,
            sessionId: session.id,
            label: session.label,
            category: session.category,
            ip: session.client.ip,
            method: spec.method,
            path: spec.path,
            sentAt,
            status: response.status,
            blockedByEdge: response.blockedByEdge,
            edgeRequestId: response.edgeRequestId ?? null,
            succeeded: spec.succeeded === undefined ? null : spec.succeeded(response),
            transportError: response.transportError ?? null,
          });
          return response;
        },
      });
    }),
  );
  agent.destroy();
  return records.sort((a, b) => a.sentAt - b.sentAt || a.seq - b.seq);
}
