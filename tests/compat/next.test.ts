import { type Target, defineCompatSuite } from "./src/suite";

const NEXT_BIN = "node_modules/next/dist/bin/next";

const next = (major: number, react: number): Target => ({
  framework: "next",
  major,
  packages: [`next@${major}`, `react@${react}`, `react-dom@${react}`],
  build: [NEXT_BIN, "build"],
  commands: {
    "preload-cjs": ["--require", "@immune/node/register", NEXT_BIN, "start", "-H", "127.0.0.1"],
    "esm-initialize": ["server.mjs"],
  },
  // The agent has no source of route templates for Next: it reports the normalized path.
  templateRoute: "/api/accounts/acme",
});

defineCompatSuite(next(14, 18));
defineCompatSuite(next(15, 19));
