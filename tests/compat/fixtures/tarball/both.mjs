import { createRequire } from "node:module";
import { ImmuneBlockedError, immune } from "@immune/node";

const fromRequire = createRequire(import.meta.url)("@immune/node");

process.stdout.write(
  JSON.stringify({
    sameAgent: fromRequire.immune === immune,
    crossFormatInstanceof: new fromRequire.ImmuneBlockedError("request", 403) instanceof ImmuneBlockedError,
  }),
);
