import Fastify from "fastify";
const app = Fastify();
app.get<{ Params: { id: string } }>("/users/:id", async (request) => ({ id: request.params.id }));
await app.listen({ port: Number(process.env.PORT ?? 3001) });
