import { createServer } from "node:http";

const { immune } = await import("@immune/node");
await immune.initialize({
  apiKey: process.env.COMPAT_API_KEY,
  applicationId: process.env.COMPAT_APP_ID,
  controlPlaneUrl: process.env.COMPAT_CONTROL_PLANE_URL,
  cacheDir: process.env.COMPAT_CACHE_DIR,
});
const { default: next } = await import("next");

const app = next({ dev: false, hostname: "127.0.0.1", port: Number(process.env.PORT) });
await app.prepare();
const handle = app.getRequestHandler();
createServer((req, res) => handle(req, res)).listen(Number(process.env.PORT), "127.0.0.1");
