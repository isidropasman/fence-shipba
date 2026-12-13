import type { NormalizedLogEntry } from "@immune/log-drain/vercel";
import { describe, expect, it } from "vitest";
import { mapDatadogEvent } from "../src/datadog";
import {
  DATADOG_INTAKE_LIMITS,
  LAB_SYNTHETIC_TAG,
  buildLabIntakeBatches,
  labSeedDatadogLogs,
} from "../src/datadog-intake";
import { API_KEY, CHROME, T0, fakeFetch, hang, json } from "./fake-datadog";

const META = { service: "immune-lab", ddsource: "immune-lab", ddtags: ["immune_seed_run:abc123"] };

const entries = (count: number, overrides: Partial<NormalizedLogEntry> = {}): NormalizedLogEntry[] =>
  Array.from({ length: count }, (_, i) => ({
    timestamp: T0 - 60_000 + i,
    ip: `203.0.113.${(i % 200) + 1}`,
    userAgent: CHROME,
    method: "GET",
    path: `/productos/${i % 5}`,
    status: 200,
    ...overrides,
  }));

const accepted = () => json({}, 202);

describe("buildLabIntakeBatches", () => {
  it("stays inside the documented limits by default", () => {
    expect(DATADOG_INTAKE_LIMITS.maxBatchBytes).toBeLessThanOrEqual(5 * 1024 * 1024);
    expect(DATADOG_INTAKE_LIMITS.maxBatchEntries).toBeLessThanOrEqual(1000);
    expect(DATADOG_INTAKE_LIMITS.maxLogBytes).toBeLessThanOrEqual(1024 * 1024);
    expect(DATADOG_INTAKE_LIMITS.maxAgeMs).toBeLessThan(18 * 60 * 60 * 1000);
  });

  it("splits by entry count", () => {
    const built = buildLabIntakeBatches(entries(2300), META, { now: T0 });
    if (!built.ok) throw new Error(built.error.code);
    expect(built.value.sizes).toEqual([1000, 1000, 300]);
    expect(built.value.batches.map((batch) => (JSON.parse(batch) as unknown[]).length)).toEqual([
      1000, 1000, 300,
    ]);
  });

  it("splits by bytes and never exceeds the batch cap", () => {
    const limits = { ...DATADOG_INTAKE_LIMITS, maxBatchBytes: 4096 };
    const built = buildLabIntakeBatches(entries(60), META, { now: T0, limits });
    if (!built.ok) throw new Error(built.error.code);
    expect(built.value.batches.length).toBeGreaterThan(1);
    expect(built.value.sizes.reduce((sum, size) => sum + size, 0)).toBe(60);
    for (const batch of built.value.batches) {
      expect(Buffer.byteLength(batch, "utf8")).toBeLessThanOrEqual(4096);
      expect(Array.isArray(JSON.parse(batch))).toBe(true);
    }
  });

  it("skips logs that are too old, in the future or oversized", () => {
    const limits = { ...DATADOG_INTAKE_LIMITS, maxLogBytes: 600 };
    const input = [
      ...entries(2),
      ...entries(1, { timestamp: T0 - 18 * 60 * 60 * 1000 }),
      ...entries(1, { timestamp: T0 + 1 }),
      ...entries(1, { path: `/${"x".repeat(700)}` }),
    ];
    const built = buildLabIntakeBatches(input, META, { now: T0, limits });
    if (!built.ok) throw new Error(built.error.code);
    expect(built.value.sizes).toEqual([2]);
    expect(built.value.skipped).toEqual({ tooOld: 1, inFuture: 1, oversized: 1 });
  });

  it("always tags the logs as synthetic and rejects tags that would split", () => {
    const built = buildLabIntakeBatches(entries(1), { service: "web", ddsource: "nginx" }, { now: T0 });
    if (!built.ok) throw new Error(built.error.code);
    expect(built.value.tags).toEqual([LAB_SYNTHETIC_TAG]);
    for (const ddtags of [["env:prod,immune_synthetic:false"], ["has space:x"], [""]]) {
      expect(buildLabIntakeBatches(entries(1), { ...META, ddtags }, { now: T0 })).toMatchObject({
        ok: false,
        error: { code: "invalid_config" },
      });
    }
    expect(buildLabIntakeBatches(entries(1), { ...META, service: "a b" }, { now: T0 }).ok).toBe(false);
  });

  it("writes logs that the search mapping reads back unchanged", () => {
    const entry: NormalizedLogEntry = { ...entries(1)[0], country: "AR" } as NormalizedLogEntry;
    const built = buildLabIntakeBatches([entry], META, { now: T0 });
    if (!built.ok) throw new Error(built.error.code);
    const [log] = JSON.parse(built.value.batches[0] ?? "[]") as Record<string, unknown>[];
    expect(log).toMatchObject({
      ddsource: "immune-lab",
      service: "immune-lab",
      ddtags: `${LAB_SYNTHETIC_TAG},immune_seed_run:abc123`,
      message: "GET /productos/0 200",
    });
    const { ddsource, ddtags, service, message, timestamp, ...attributes } = log ?? {};
    const mapped = mapDatadogEvent({ id: "1", attributes: { timestamp, attributes } }, {}, { now: T0 });
    expect(mapped).toEqual({ ok: true, id: "1", value: entry });
  });
});

describe("labSeedDatadogLogs", () => {
  it("posts each batch to the intake host with only the API key", async () => {
    const { fetch, calls } = fakeFetch([accepted]);
    const result = await labSeedDatadogLogs(
      { site: "datadoghq.eu", apiKey: API_KEY, fetch, now: T0 },
      entries(1500),
      META,
    );
    expect(result).toEqual({
      ok: true,
      value: {
        sent: 1500,
        batches: 2,
        skipped: { tooOld: 0, inFuture: 0, oversized: 0 },
        tags: [LAB_SYNTHETIC_TAG, "immune_seed_run:abc123"],
      },
    });
    expect(calls.map((call) => call.url)).toEqual(
      Array(2).fill("https://http-intake.logs.datadoghq.eu/api/v2/logs"),
    );
    expect(calls[0]?.headers).toMatchObject({ "DD-API-KEY": API_KEY, "Content-Type": "application/json" });
    expect(calls[0]?.headers).not.toHaveProperty("DD-APPLICATION-KEY");
    expect(calls[0]?.redirect).toBe("error");
    expect((calls[1]?.body as unknown[]).length).toBe(500);
  });

  it("stops at the first failing batch and reports how many logs went through", async () => {
    const { fetch, calls } = fakeFetch([
      accepted,
      () => json({ errors: [{ title: "Forbidden", detail: API_KEY }] }, 403),
    ]);
    const result = await labSeedDatadogLogs(
      { site: "datadoghq.com", apiKey: API_KEY, fetch, now: T0 },
      entries(2500),
      META,
    );
    expect(result).toEqual({
      ok: false,
      error: { sent: 1000, error: { code: "http", status: 403, detail: "Forbidden: [redacted]" } },
    });
    expect(calls).toHaveLength(2);
  });

  it("reports rate limiting, timeouts and bad configuration as errors", async () => {
    const config = { site: "datadoghq.com", apiKey: API_KEY, now: T0 };
    const limited = fakeFetch([() => json({}, 429, { "x-ratelimit-reset": "30" })]);
    expect(await labSeedDatadogLogs({ ...config, fetch: limited.fetch }, entries(1), META)).toEqual({
      ok: false,
      error: { sent: 0, error: { code: "rate_limited", retryAfterMs: 30_000, attempts: 1 } },
    });
    const slow = fakeFetch([hang]);
    expect(
      await labSeedDatadogLogs({ ...config, fetch: slow.fetch, timeoutMs: 20 }, entries(1), META),
    ).toEqual({
      ok: false,
      error: { sent: 0, error: { code: "timeout", timeoutMs: 20 } },
    });
    const unused = fakeFetch([accepted]);
    expect(
      await labSeedDatadogLogs({ ...config, site: "example.com", fetch: unused.fetch }, entries(1), META),
    ).toEqual({
      ok: false,
      error: { sent: 0, error: { code: "invalid_site" } },
    });
    expect(
      await labSeedDatadogLogs({ ...config, apiKey: "", fetch: unused.fetch }, entries(1), META),
    ).toMatchObject({
      ok: false,
      error: { error: { code: "invalid_config" } },
    });
    expect(unused.calls).toHaveLength(0);
  });

  it("sends nothing when there is nothing to send", async () => {
    const { fetch, calls } = fakeFetch([accepted]);
    const result = await labSeedDatadogLogs(
      { site: "datadoghq.com", apiKey: API_KEY, fetch, now: T0 },
      [],
      META,
    );
    expect(result).toMatchObject({ ok: true, value: { sent: 0, batches: 0 } });
    expect(calls).toHaveLength(0);
  });
});
