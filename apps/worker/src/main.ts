import { createRuntime } from "@immune/control-plane";
import { startWorker } from "./index";

const runtime = await createRuntime();
const redisUrl = runtime.ctx.config.redisUrl;
if (!redisUrl) {
  runtime.ctx.log.error("REDIS_URL is not set; the worker needs Redis (the control plane does not)");
  await runtime.close();
  process.exit(1);
}
const worker = await startWorker(runtime.ctx, redisUrl);
runtime.ctx.log.info("worker started");

let stopping = false;
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    if (stopping) return;
    stopping = true;
    worker
      .close()
      .then(() => runtime.close())
      .then(
        () => process.exit(0),
        () => process.exit(1),
      );
  });
}
