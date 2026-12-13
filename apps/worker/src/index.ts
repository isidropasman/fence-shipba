import { buildCandidate, closeIdleDrainWindows, type Ctx, escalateStaleIncidents, ingestAdvisories, isAdvisorySource, listApplications, matchTenantExposures, postShadowReports, pullLogSources, runAlarmAgents, runRetention, timeOutVerifications } from "@fence/control-plane";
import { type Job, Queue, Worker } from "bullmq";

export const QUEUE = "fence-maintenance";

export const SCHEDULES = [
  { name: "advisory-ingest", everyMs: 60 * 60_000, data: { sources: ["osv", "kev", "epss"] } },
  { name: "baseline-rebuild", everyMs: 24 * 60 * 60_000, data: {} },
  { name: "retention-cleanup", everyMs: 60 * 60_000, data: {} },
  { name: "verification-timeouts", everyMs: 60_000, data: {} },
  { name: "incident-escalation", everyMs: 60_000, data: {} },
  { name: "log-drain-window-close", everyMs: 60_000, data: {} },
  // A tick, not the pull interval: each source carries its own next pull time and is skipped until it is due.
  { name: "log-source-pull", everyMs: 15_000, data: {} },
  { name: "shadow-reports", everyMs: 10 * 60_000, data: {} },
  // Alarm agents run here, never in the drain request: each tick drains a bounded batch of pending firings.
  { name: "alarm-agent", everyMs: 5_000, data: {} },
] as const;

export type JobName = (typeof SCHEDULES)[number]["name"];

/**
 * Every job is safe to run twice and safe to retry: each one re-derives its work from the database (expired rows,
 * stuck jobs, unacknowledged incidents) instead of trusting its payload.
 */
export async function runJob(ctx: Ctx, name: string, data: Record<string, unknown>): Promise<Record<string, unknown>> {
  switch (name) {
    case "advisory-ingest": {
      const sources = Array.isArray(data.sources) ? data.sources.filter(isAdvisorySource) : [];
      const results = [];
      for (const source of sources) results.push(await ingestAdvisories(ctx, source, undefined));
      const tenants = new Set((await listApplications(ctx)).map((a) => a.tenantId));
      let exposures = 0;
      if (results.some((r) => r.ingested + r.updated > 0)) for (const tenantId of tenants) exposures += await matchTenantExposures(ctx, tenantId);
      return { results: results.map(({ ids: _ids, ...r }) => r), exposuresCreated: exposures };
    }
    case "baseline-rebuild": {
      // Rebuilds only ever produce candidates; promotion stays a human decision.
      let built = 0;
      for (const app of await listApplications(ctx)) if ((await buildCandidate(ctx, app.tenantId, app.id, 30)).ok) built++;
      return { candidatesBuilt: built };
    }
    case "retention-cleanup":
      return runRetention(ctx);
    case "verification-timeouts":
      return { timedOut: await timeOutVerifications(ctx) };
    case "incident-escalation":
      return { escalated: await escalateStaleIncidents(ctx) };
    case "log-drain-window-close":
      return closeIdleDrainWindows(ctx);
    case "log-source-pull":
      return pullLogSources(ctx);
    case "shadow-reports":
      return { posted: await postShadowReports(ctx) };
    case "alarm-agent":
      return runAlarmAgents(ctx);
    default:
      throw new Error(`unknown job ${name}`);
  }
}

export interface RunningWorker {
  close(): Promise<void>;
}

export async function startWorker(ctx: Ctx, redisUrl: string): Promise<RunningWorker> {
  const url = new URL(redisUrl);
  const connection = { host: url.hostname, port: Number(url.port || 6379), ...(url.password ? { password: decodeURIComponent(url.password) } : {}), maxRetriesPerRequest: null };
  const queue = new Queue(QUEUE, { connection, defaultJobOptions: { attempts: 3, backoff: { type: "exponential", delay: 5000 }, removeOnComplete: { count: 100 }, removeOnFail: { count: 500 } } });
  // Scheduler ids are stable, so restarting the worker (or running several) never duplicates a schedule.
  for (const s of SCHEDULES) await queue.upsertJobScheduler(s.name, { every: s.everyMs }, { name: s.name, data: s.data });
  const worker = new Worker(
    QUEUE,
    async (job: Job) => {
      const started = Date.now();
      const result = await runJob(ctx, job.name, typeof job.data === "object" && job.data !== null ? (job.data as Record<string, unknown>) : {});
      ctx.log.info({ job: job.name, ms: Date.now() - started, result }, "job completed");
      return result;
    },
    { connection, concurrency: 2 },
  );
  worker.on("failed", (job, e) => ctx.log.error({ job: job?.name, attempt: job?.attemptsMade, err: e.message }, "job failed"));
  worker.on("error", (e) => ctx.log.warn({ err: e.message }, "worker connection error"));
  return {
    async close() {
      await worker.close();
      await queue.close();
    },
  };
}
