import { createLogShipper } from "./access-log";
import { createApp } from "./app";

const port = Number.parseInt(process.env.PORT ?? "4210", 10);
// Loopback only: the public entrance is the tunnel in front, whose client-address headers the access log trusts.
const host = process.env.HOST ?? "127.0.0.1";
const drainUrl = process.env.LEDGERLY_LOG_DRAIN_URL;
const drainSecret = process.env.LEDGERLY_LOG_DRAIN_SECRET;
const shipper = drainUrl && drainSecret ? createLogShipper({ url: drainUrl, secret: drainSecret }) : null;

const { app } = createApp({
  variant: "unprotected",
  fixed: false,
  appVersion: "2.3.0",
  deploymentId: "ledgerly-2.3.0",
  accessLog: { ship: shipper?.push },
});
const server = app.listen(port, host);

async function shutdown(): Promise<void> {
  server.close();
  if (shipper) await shipper.stop();
  process.exit(0);
}
process.on("SIGTERM", () => void shutdown());
process.on("SIGINT", () => void shutdown());
