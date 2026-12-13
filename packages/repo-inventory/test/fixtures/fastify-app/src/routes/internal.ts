import type { FastifyInstance } from "fastify";

export default async function internal(fastify: FastifyInstance): Promise<void> {
  fastify.get("/metrics", async () => "");
}
