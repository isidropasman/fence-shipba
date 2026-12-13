import { createHmac, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdir, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { LocalNodeEnforcer } from "@immune/enforcer-sdk/local";
import { inventory } from "@immune/instrumentation/inventory";
import type { PolicyBundle } from "@immune/policy-schema";
import { type BundleRejection, type Result, hashToken, safeEqual, verifyBundle } from "@immune/security";
import {
  type AgentHeartbeat,
  type AgentRegisterRequest,
  type AgentRegisterResponse,
  AgentRegisterResponseSchema,
  type BundleAck,
  type EnforcementRecord,
  type TelemetryBatch,
} from "@immune/shared-types";
import { BatchExporter } from "@immune/telemetry";
import { riskEngine } from "./risk";

import { version as agentVersion } from "../package.json";
const BODY_FORMATS: ReadonlySet<string> = new Set(["application/json", "application/x-www-form-urlencoded", "multipart/form-data", "text/plain", "application/xml", "text/xml"]);

export interface Options {
  apiKey?: string;
  applicationId?: string;
  controlPlaneUrl?: string;
  cacheDir?: string;
  deploymentId?: string;
  appVersion?: string;
  instanceId?: string;
  queueCapacity?: number;
  timeoutMs?: number;
  bodyLimitBytes?: number;
  autoInstrument?: boolean;
  failClosedOnContainmentError?: boolean;
  /** Set when the app runs behind a proxy or load balancer: the client address is read from X-Forwarded-For. */
  trustProxy?: boolean;
}
type Item = { event: TelemetryBatch["events"][number]; contentType?: string } | { record: EnforcementRecord };
function revisionOf(input: unknown): number {
  try {
    if (input && typeof input === "object" && "payload" in input && typeof input.payload === "string") {
      const parsed: unknown = JSON.parse(Buffer.from(input.payload, "base64url").toString());
      if (
        parsed &&
        typeof parsed === "object" &&
        "revision" in parsed &&
        typeof parsed.revision === "number" &&
        Number.isSafeInteger(parsed.revision)
      )
        return parsed.revision;
    }
  } catch {}
  return 0;
}
export class Control {
  readonly enforcer = new LocalNodeEnforcer();
  readonly exporter: BatchExporter<Item>;
  readonly applicationId: string;
  readonly deploymentId?: string;
  appVersion?: string;
  private readonly apiKey: string;
  private readonly url: string;
  private readonly cacheDir: string;
  private readonly file: string;
  private readonly instanceId: string;
  private readonly timers = new Set<NodeJS.Timeout>();
  private stopped = false;
  private registered = false;
  private acknowledgedRevision = 0;
  private readonly life = new AbortController();
  private readonly times = new Float64Array(2048);
  private samples = 0;
  private lastSync = 0;
  private rejected?: string;
  private cacheError = false;
  private registration?: AgentRegisterResponse;
  private bundle?: PolicyBundle;
  private syncing?: Promise<void>;
  scorer?: ReturnType<typeof riskEngine>;
  constructor(readonly opts: Options) {
    this.apiKey = opts.apiKey ?? process.env.IMMUNE_API_KEY ?? "";
    this.applicationId = opts.applicationId ?? process.env.IMMUNE_APP_ID ?? "";
    this.url = (
      opts.controlPlaneUrl ??
      process.env.IMMUNE_CONTROL_PLANE_URL ??
      "http://localhost:4100"
    ).replace(/\/$/, "");
    this.deploymentId = opts.deploymentId ?? process.env.IMMUNE_DEPLOYMENT_ID;
    this.appVersion = opts.appVersion ?? process.env.IMMUNE_APP_VERSION;
    this.instanceId = opts.instanceId ?? randomUUID();
    this.cacheDir = opts.cacheDir ?? process.env.IMMUNE_CACHE_DIR ?? ".immune";
    this.file = join(this.cacheDir, `${hashToken(`${this.url}\0${this.applicationId}`)}.json`);
    this.exporter = new BatchExporter((items, dropped, signal) => this.exportBatch(items, dropped, signal), {
      capacity: opts.queueCapacity,
      timeoutMs: opts.timeoutMs,
    });
    if (this.apiKey && this.applicationId) this.restore();
  }
  get revision() {
    return this.bundle?.revision ?? 0;
  }
  get paused() {
    return this.bundle?.protectionPaused ?? false;
  }
  get tenantId() {
    return this.registration?.tenantId ?? "";
  }
  get pseudonymKey() {
    return this.registration?.pseudonymKey;
  }
  recordTime(us: number) {
    this.times[this.samples++ % this.times.length] = us;
  }
  status() {
    const sorted = this.times.slice(0, Math.min(this.samples, this.times.length)).sort();
    return {
      registered: this.registered,
      agentId: this.registration?.agentId,
      activeBundleRevision: this.revision,
      bundleStale: !!this.bundle && this.bundle.expiresAt <= Date.now(),
      protectionPaused: this.paused,
      policyCount: this.enforcer.size,
      queueDepth: this.exporter.queue.size,
      droppedEventsTotal: this.exporter.queue.dropped,
      evaluationErrors: this.enforcer.errors,
      evalP50Us: sorted[Math.floor(sorted.length * 0.5)],
      evalP99Us: sorted[Math.floor(sorted.length * 0.99)],
      lastSyncAt: this.lastSync,
      lastRejection: this.rejected,
      cacheError: this.cacheError,
    };
  }
  private mac(data: string) {
    return createHmac("sha256", this.apiKey).update("immune-cache-v1\0").update(data).digest("hex");
  }
  private restore() {
    try {
      const envelope: unknown = JSON.parse(readFileSync(this.file, "utf8"));
      if (
        !envelope ||
        typeof envelope !== "object" ||
        !("data" in envelope) ||
        !("mac" in envelope) ||
        typeof envelope.data !== "string" ||
        typeof envelope.mac !== "string" ||
        !safeEqual(this.mac(envelope.data), envelope.mac)
      ) {
        this.cacheError = true;
        return;
      }
      const cached = JSON.parse(envelope.data) as { registration: unknown; signed: unknown };
      const info = AgentRegisterResponseSchema.parse(cached.registration);
      const restored = this.install(cached.signed, info);
      if (!restored.ok) {
        this.rejected = restored.error;
        this.cacheError = true;
      } else this.registration = info;
    } catch (e) {
      this.cacheError = !(e instanceof Error && "code" in e && e.code === "ENOENT");
    }
  }
  private async save(signed: unknown) {
    try {
      const data = JSON.stringify({ registration: this.registration, signed });
      const tmp = `${this.file}.${randomUUID()}`;
      await mkdir(this.cacheDir, { recursive: true, mode: 0o700 });
      await writeFile(tmp, JSON.stringify({ data, mac: this.mac(data) }), { mode: 0o600, flag: "wx" });
      await rename(tmp, this.file);
      this.cacheError = false;
    } catch {
      this.cacheError = true;
    }
  }
  private install(
    signed: unknown,
    info: AgentRegisterResponse,
  ): Result<number, BundleRejection | "invalid-policy"> {
    try {
      const result = verifyBundle(signed, {
        trustedKeys: info.trustedKeys,
        tenantId: info.tenantId,
        applicationId: this.applicationId,
        agentVersion,
        activeRevision: this.revision,
        now: Date.now(),
      });
      if (!result.ok) return result;
      const bundle = result.value;
      const profile = bundle.behaviorProfile;
      const previous = this.bundle?.behaviorProfile;
      const scorer =
        profile &&
        previous &&
        profile.baselineId === previous.baselineId &&
        profile.baselineRevision === previous.baselineRevision
          ? this.scorer
          : riskEngine(profile);
      const policies = bundle.protectionPaused
        ? bundle.policies.map((p) => ({ ...p, mode: "shadow" as const }))
        : bundle.policies;
      if (!this.enforcer.replace(policies)) return { ok: false, error: "invalid-policy" };
      this.scorer = scorer;
      this.bundle = bundle;
      return { ok: true, value: bundle.revision };
    } catch {
      return { ok: false, error: "malformed-payload" };
    }
  }
  private async request(path: string, body?: unknown, signal?: AbortSignal) {
    try {
      const response = await fetch(this.url + path, {
        method: body === undefined ? "GET" : "POST",
        headers: {
          authorization: `Bearer ${this.apiKey}`,
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.any([
          this.life.signal,
          signal ?? AbortSignal.timeout(this.opts.timeoutMs ?? 3000),
        ]),
      });
      if (!response.ok) {
        await response.body?.cancel();
        return;
      }
      if (body !== undefined && path !== "/v1/agents/register") {
        await response.body?.cancel();
        return { status: response.status };
      }
      if (response.status === 204) return { status: 204 };
      const reader = response.body?.getReader();
      if (!reader) return;
      const parts: Uint8Array[] = [];
      let bytes = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.length;
        if (bytes > 16 * 1024 * 1024) {
          await reader.cancel();
          return { status: response.status, data: null };
        }
        parts.push(value);
      }
      try {
        return { status: response.status, data: JSON.parse(Buffer.concat(parts).toString()) as unknown };
      } catch {
        return { status: response.status, data: null };
      }
    } catch {
      return;
    }
  }
  private schedule(ms: number, fn: () => Promise<unknown>) {
    if (this.stopped) return;
    const timer = setTimeout(
      async () => {
        this.timers.delete(timer);
        try {
          await fn();
        } catch {}
        this.schedule(ms, fn);
      },
      Math.max(20, Math.min(ms, 2147483647)),
    );
    this.timers.add(timer.unref());
  }
  private async register(request: AgentRegisterRequest) {
    const response = await this.request("/v1/agents/register", request);
    const parsed = AgentRegisterResponseSchema.safeParse(response?.data);
    if (
      !parsed.success ||
      this.stopped ||
      !parsed.data.pseudonymKey ||
      (this.registration && parsed.data.tenantId !== this.registration.tenantId)
    )
      return false;
    this.registration = parsed.data;
    this.registered = true;
    return true;
  }
  async start() {
    if (!this.apiKey || !this.applicationId) return;
    const tree = await inventory();
    this.appVersion ??= tree.appVersion;
    const request: AgentRegisterRequest = {
      ...tree,
      applicationId: this.applicationId,
      instanceId: this.instanceId,
      agentVersion,
      runtime: {
        name: "node",
        version: process.versions.node,
        platform: process.platform,
        arch: process.arch,
      },
      deploymentId: this.deploymentId,
      appVersion: this.appVersion,
      gitCommit: process.env.IMMUNE_GIT_COMMIT,
      containerImage: process.env.IMMUNE_CONTAINER_IMAGE,
      capabilities: ["http", "https", "request", "identity", "operation", "request.bodyKeys", "session-risk", "origin-pseudosession", "auth-heuristics", "payload-signatures"],
      unsupported: ["websocket", "upgrade", "http2"],
    };
    await this.connect(request);
  }
  private async connect(request: AgentRegisterRequest) {
    if (this.stopped) return;
    if (!(await this.register(request))) {
      if (!this.stopped) {
        const timer = setTimeout(() => {
          this.timers.delete(timer);
          void this.connect(request).catch(() => {});
        }, 1000);
        this.timers.add(timer.unref());
      }
      return;
    }
    const info = this.registration!;
    await this.sync(request);
    this.schedule(info.pollIntervalMs, () => this.sync(request));
    this.schedule(info.telemetryFlushMs, () => this.exporter.flush());
    this.schedule(info.heartbeatMs, () => this.heartbeat());
    await this.heartbeat();
  }
  private sync(request: AgentRegisterRequest) {
    this.syncing = this.poll(request);
    return this.syncing;
  }
  private async poll(request: AgentRegisterRequest) {
    const response = await this.request(
      `/v1/policy-bundles/current?${new URLSearchParams({ ...this.ids(), after: String(this.revision) })}`,
    );
    if (this.stopped || !response) return;
    this.lastSync = Date.now();
    if (response.status === 204) {
      if (this.revision > this.acknowledgedRevision) await this.ack(this.revision, "active");
      return;
    }
    const signed = response.data;
    let result = this.install(signed, this.registration!);
    if (!result.ok && result.error === "unknown-key" && (await this.register(request)))
      result = this.install(signed, this.registration!);
    const revision = result.ok ? result.value : revisionOf(signed);
    const received = this.ack(revision, "received");
    if (result.ok) {
      this.rejected = undefined;
      await Promise.all([received, this.save(signed)]);
      await this.ack(revision, "active");
    } else {
      this.rejected = result.error;
      await received;
      await this.ack(revision, "rejected", result.error);
    }
  }
  private async ack(revision: number, status: BundleAck["status"], reason?: string) {
    const response = await this.request("/v1/policy-bundles/ack", {
      ...this.ids(),
      revision,
      status,
      reason,
      at: Date.now(),
    } satisfies BundleAck);
    if (status === "active" && response?.status === 204) this.acknowledgedRevision = revision;
  }
  private ids() {
    return { agentId: this.registration!.agentId, applicationId: this.applicationId };
  }
  private heartbeat() {
    const {
      activeBundleRevision,
      bundleStale,
      protectionPaused,
      queueDepth,
      droppedEventsTotal,
      evalP50Us,
      evalP99Us,
    } = this.status();
    return this.request("/v1/agents/heartbeat", {
      ...this.ids(),
      at: Date.now(),
      activeBundleRevision,
      bundleStale,
      protectionPaused,
      queueDepth,
      droppedEventsTotal,
      evalP50Us,
      evalP99Us,
      rssBytes: process.memoryUsage.rss(),
    } satisfies AgentHeartbeat);
  }
  private async exportBatch(items: Item[], droppedEvents: number, signal: AbortSignal) {
    if (!this.registered) return false;
    const batch: TelemetryBatch = {
      ...this.ids(),
      sentAt: Date.now(),
      droppedEvents,
      events: [],
      enforcement: [],
    };
    const counts = new Map<string, number>();
    const contentTypes = new Map<string, Set<string>>();
    for (const item of items) {
      if ("record" in item) batch.enforcement.push(item.record);
      else {
        batch.events.push(item.event);
        if (item.event.statusCode !== undefined) {
          const key = `${item.event.method} ${item.event.normalizedRoute}`;
          counts.set(key, (counts.get(key) ?? 0) + 1);
          if (item.contentType) {
            // The header is client-chosen and multipart boundaries differ per request, so raw values would fill the
            // cap with noise; body formats the control plane reasons about are always kept.
            const type = (item.contentType.split(";")[0] ?? "").trim().toLowerCase().slice(0, 100);
            const seen = contentTypes.get(key) ?? new Set<string>();
            if (type && (seen.size < 8 || BODY_FORMATS.has(type))) contentTypes.set(key, seen.add(type));
          }
        }
      }
    }
    batch.endpoints = Array.from(counts, ([key, count]) => ({
      method: key.slice(0, key.indexOf(" ")),
      route: key.slice(key.indexOf(" ") + 1),
      count,
      ...(contentTypes.has(key) ? { contentTypes: [...(contentTypes.get(key) ?? [])] } : {}),
    }));
    return (await this.request("/v1/telemetry", batch, signal))?.status === 202;
  }
  async stop() {
    this.stopped = true;
    for (const timer of this.timers) clearTimeout(timer);
    await this.exporter.flush();
    this.life.abort();
    await this.syncing;
  }
}
