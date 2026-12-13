import { createRuntime, type Runtime } from "@immune/control-plane";
import { createScratchDatabase } from "@immune/db/migrate";
import { Queue, QueueEvents } from "bullmq";
import pino from "pino";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { QUEUE, runJob, SCHEDULES, startWorker } from "../src/index";

const REDIS_URL = process.env.REDIS_URL ?? "redis://localhost:56380";
let scratch: Awaited<ReturnType<typeof createScratchDatabase>>;
let runtime: Runtime;

beforeAll(async () => {
  scratch = await createScratchDatabase();
  runtime = await createRuntime({ config: { databaseUrl: scratch.url, redisUrl: REDIS_URL }, logger: pino({ level: "silent" }) });
});
afterAll(async () => {
  await runtime.close();
  await scratch.drop();
});

describe("worker", () => {
  it("runs every scheduled job against the real database, and rejects unknown jobs", async () => {
    for (const s of SCHEDULES) {
      const result = await runJob(runtime.ctx, s.name, s.data);
      expect(typeof result, s.name).toBe("object");
    }
    await expect(runJob(runtime.ctx, "drop-everything", {})).rejects.toThrow(/unknown job/);
  });

  it("processes a queued job through BullMQ on Redis and registers each schedule once", async () => {
    const url = new URL(REDIS_URL);
    const connection = { host: url.hostname, port: Number(url.port), maxRetriesPerRequest: null };
    const worker = await startWorker(runtime.ctx, REDIS_URL);
    const again = await startWorker(runtime.ctx, REDIS_URL);
    const queue = new Queue(QUEUE, { connection });
    const events = new QueueEvents(QUEUE, { connection });
    try {
      await events.waitUntilReady();
      const job = await queue.add("retention-cleanup", {});
      const result = await job.waitUntilFinished(events, 15_000);
      expect(result).toMatchObject({ behavioral_events: 0, audit_events: 0 });
      const schedulers = await queue.getJobSchedulers();
      expect(schedulers.map((s) => s.key).sort()).toEqual(SCHEDULES.map((s) => s.name).sort());
    } finally {
      await events.close();
      await queue.close();
      await worker.close();
      await again.close();
    }
  });
});
