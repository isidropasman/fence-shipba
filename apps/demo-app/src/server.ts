import { createApp } from "./app";
import { createControlApp } from "./control";

function port(name: string, fallback: number): number {
  const parsed = Number.parseInt(process.env[name] ?? "", 10);
  return Number.isInteger(parsed) && parsed > 0 && parsed < 65536 ? parsed : fallback;
}

const fixed = process.env.FIXED === "1";
const appVersion = process.env.IMMUNE_APP_VERSION ?? (fixed ? "2.3.1" : "2.3.0");
const deploymentId = process.env.IMMUNE_DEPLOYMENT_ID ?? (fixed ? "ledgerly-2.3.1-fixed" : "ledgerly-2.3.0-affected");
const variant = process.env.LEDGERLY_VARIANT === "protected" ? "protected" : "unprotected";
const appPort = port("PORT", variant === "protected" ? 4202 : 4201);
const controlPort = port("CONTROL_PORT", appPort + 10);
const host = process.env.HOST ?? "127.0.0.1";

const { app, state } = createApp({ variant, fixed, appVersion, deploymentId });
const server = app.listen(appPort, host);
const control = createControlApp(state, `http://127.0.0.1:${appPort}`).listen(controlPort, host);

process.stdout.write(`${JSON.stringify({ msg: "ledgerly listening", variant, appPort, controlPort, appVersion, deploymentId, fixed })}\n`);

function shutdown(): void {
  server.close();
  control.close();
  setTimeout(() => process.exit(0), 500).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
