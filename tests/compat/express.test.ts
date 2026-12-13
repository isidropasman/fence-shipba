import { type Target, defineCompatSuite } from "./src/suite";

const express = (major: number): Target => ({
  framework: "express",
  major,
  packages: [`express@${major}`],
  commands: {
    "preload-cjs": ["--require", "@immune/node/register", "preload.cjs"],
    "esm-initialize": ["initialize.mjs"],
  },
  templateRoute: "/api/accounts/:slug",
});

defineCompatSuite(express(4));
defineCompatSuite(express(5));
