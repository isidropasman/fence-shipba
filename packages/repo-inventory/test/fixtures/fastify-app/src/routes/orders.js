export default async function orders(fastify) {
  fastify.addHook("preHandler", async (request) => {
    await request.jwtVerify();
  });

  fastify.get("/", async () => []);

  fastify.post("/", async (request) => {
    const { sku, quantity } = request.body;
    return { sku, quantity };
  });

  fastify.post("/:id/attachments", async (request) => {
    const file = await request.file();
    return { name: file.filename };
  });

  fastify.get(`/${process.env.EXPORT_NAME}`, async () => ({}));
}
