const { immune } = await import("@immune/node");
await immune.initialize({
  apiKey: process.env.COMPAT_API_KEY,
  applicationId: process.env.COMPAT_APP_ID,
  controlPlaneUrl: process.env.COMPAT_CONTROL_PLANE_URL,
  cacheDir: process.env.COMPAT_CACHE_DIR,
});
const { default: express } = await import("express");

const app = express();
app.get("/api/ok", (_req, res) => res.json({ handler: "ok" }));
app.get("/api/restricted", (_req, res) => res.json({ handler: "restricted" }));
app.get("/api/items/:id", (req, res) => res.json({ handler: "item", id: req.params.id }));
app.get("/api/accounts/:slug", (req, res) => res.json({ handler: "account", slug: req.params.slug }));
app.listen(Number(process.env.PORT), "127.0.0.1");
