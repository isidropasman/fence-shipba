import formbody from "@fastify/formbody";
import Fastify from "fastify";
import { accountRoutes } from "./routes/accounts";
import orders from "./routes/orders";

const app = Fastify({ logger: false });
const mountPoint = process.env.MOUNT ?? "/x";

app.register(formbody);

app.get("/healthz", { config: { public: true } }, async () => ({ status: "ok" }));

app.register(accountRoutes, { prefix: "/api/accounts" });
app.register(orders, { prefix: "/api/orders" });
app.register(import("./routes/internal"), { prefix: mountPoint });
app.register(import("./routes/missing"), { prefix: "/missing" });

app.route({
  method: ["GET", "HEAD"],
  url: "/version",
  handler: async () => ({ version: "1.0.0" }),
});

app.route({
  method: process.env.METHOD ?? "GET",
  url: "/dynamic-method",
  handler: async () => ({}),
});

export { app };
