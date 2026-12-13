import { fileURLToPath } from "node:url";
import * as api from "@immune/node";

process.stdout.write(
  JSON.stringify({
    exports: Object.keys(api).sort(),
    methods: Object.getOwnPropertyNames(Object.getPrototypeOf(api.immune))
      .filter((name) => name !== "constructor" && typeof api.immune[name] === "function")
      .sort(),
    blockedIsError: new api.ImmuneBlockedError("request", 403) instanceof Error,
    registered: api.immune.status().registered,
    entry: fileURLToPath(import.meta.resolve("@immune/node")),
    register: fileURLToPath(import.meta.resolve("@immune/node/register")),
  }),
);
