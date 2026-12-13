import { type Target, defineCompatSuite } from "./src/suite";

const fastify = (major: number): Target => ({
  framework: "fastify",
  major,
  packages: [`fastify@${major}`],
  commands: {
    "preload-cjs": ["--require", "@immune/node/register", "preload.cjs"],
    "esm-initialize": ["initialize.mjs"],
  },
  templateRoute: "/api/accounts/:slug",
});

defineCompatSuite(fastify(4));
defineCompatSuite(fastify(5));
