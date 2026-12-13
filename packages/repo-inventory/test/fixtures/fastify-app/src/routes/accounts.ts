import type { FastifyInstance } from "fastify";

const createAccountBody = {
  type: "object",
  required: ["email"],
  properties: {
    email: { type: "string" },
    plan: { type: "string" },
  },
} as const;

export async function accountRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.get("/", { preHandler: [fastify.authenticate] }, async (request) => {
    const { status } = request.query as { status?: string };
    return { items: [], status };
  });

  fastify.post("/", { schema: { body: createAccountBody }, onRequest: fastify.authenticate }, async (request) => {
    return request.body;
  });

  fastify.get(
    "/:accountId/invoices",
    {
      schema: { querystring: { type: "object", properties: { year: { type: "integer" }, paid: { type: "boolean" } } } },
    },
    async () => [],
  );

  fastify.register(
    async (child) => {
      child.delete("/:memberId", async () => ({ removed: true }));
    },
    { prefix: "/:accountId/members" },
  );
}
