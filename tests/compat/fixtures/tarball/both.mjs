import { createRequire } from "node:module";
import { FenceBlockedError, fence } from "@fence/node";

const fromRequire = createRequire(import.meta.url)("@fence/node");

process.stdout.write(
  JSON.stringify({
    sameAgent: fromRequire.fence === fence,
    crossFormatInstanceof: new fromRequire.FenceBlockedError("request", 403) instanceof FenceBlockedError,
  }),
);
