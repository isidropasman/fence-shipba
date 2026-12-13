import type { FastifyInstance } from "fastify";

export async function detached(fastify: FastifyInstance): Promise<void> {
  fastify.get("/detached", async () => "");
}
