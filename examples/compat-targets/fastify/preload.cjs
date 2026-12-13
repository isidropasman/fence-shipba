const fastify = require("fastify");

const app = fastify();
app.get("/api/ok", async () => ({ handler: "ok" }));
app.get("/api/restricted", async () => ({ handler: "restricted" }));
app.get("/api/items/:id", async (request) => ({ handler: "item", id: request.params.id }));
app.get("/api/accounts/:slug", async (request) => ({ handler: "account", slug: request.params.slug }));
app.listen({ port: Number(process.env.PORT), host: "127.0.0.1" });
