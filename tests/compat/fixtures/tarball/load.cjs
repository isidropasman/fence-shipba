const api = require("@fence/node");

process.stdout.write(
  JSON.stringify({
    exports: Object.keys(api).sort(),
    methods: Object.getOwnPropertyNames(Object.getPrototypeOf(api.fence))
      .filter((name) => name !== "constructor" && typeof api.fence[name] === "function")
      .sort(),
    blockedIsError: new api.FenceBlockedError("request", 403) instanceof Error,
    registered: api.fence.status().registered,
    entry: require.resolve("@fence/node"),
    register: require.resolve("@fence/node/register"),
  }),
);
