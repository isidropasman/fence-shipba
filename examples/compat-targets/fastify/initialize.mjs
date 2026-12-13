const { immune } = await import("@immune/node");
await immune.initialize({
  apiKey: process.env.COMPAT_API_KEY,
  applicationId: process.env.COMPAT_APP_ID,
  controlPlaneUrl: process.env.COMPAT_CONTROL_PLANE_URL,
  cacheDir: process.env.COMPAT_CACHE_DIR,
});
const { default: fastify } = await import("fastify");

const app = fastify();
app.get("/api/ok", async () => ({ handler: "ok" }));
app.get("/api/restricted", async () => ({ handler: "restricted" }));
app.get("/api/items/:id", async (request) => ({ handler: "item", id: request.params.id }));
app.get("/api/accounts/:slug", async (request) => ({ handler: "account", slug: request.params.slug }));
await app.listen({ port: Number(process.env.PORT), host: "127.0.0.1" });
