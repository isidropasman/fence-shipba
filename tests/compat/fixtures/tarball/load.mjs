import { fileURLToPath } from "node:url";
import * as api from "@fence/node";

process.stdout.write(
  JSON.stringify({
    exports: Object.keys(api).sort(),
    methods: Object.getOwnPropertyNames(Object.getPrototypeOf(api.fence))
      .filter((name) => name !== "constructor" && typeof api.fence[name] === "function")
      .sort(),
    blockedIsError: new api.FenceBlockedError("request", 403) instanceof Error,
    registered: api.fence.status().registered,
    entry: fileURLToPath(import.meta.resolve("@fence/node")),
    register: fileURLToPath(import.meta.resolve("@fence/node/register")),
  }),
);
