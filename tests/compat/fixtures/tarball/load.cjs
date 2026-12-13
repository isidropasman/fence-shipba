const api = require("@immune/node");

process.stdout.write(
  JSON.stringify({
    exports: Object.keys(api).sort(),
    methods: Object.getOwnPropertyNames(Object.getPrototypeOf(api.immune))
      .filter((name) => name !== "constructor" && typeof api.immune[name] === "function")
      .sort(),
    blockedIsError: new api.ImmuneBlockedError("request", 403) instanceof Error,
    registered: api.immune.status().registered,
    entry: require.resolve("@immune/node"),
    register: require.resolve("@immune/node/register"),
  }),
);
