# compat-targets

Minimal apps the compatibility suite (`tests/compat`) copies into a throwaway directory, next to a freshly
installed framework version and the packed `@fence/node` tarball. They are not workspace packages and have
no `package.json` on purpose: the suite writes one per framework version.

Each framework has two entry points, one per integration path of the agent:

- `preload.cjs` / `next start`: CommonJS app, agent loaded with `node --require @fence/node/register` and
  configured through `FENCE_*` environment variables.
- `initialize.mjs` / `server.mjs`: ES module app that does `await import("@fence/node")` and calls
  `fence.initialize({...})` explicitly.

All of them expose the same four routes: `/api/ok`, `/api/restricted`, `/api/items/:id`, `/api/accounts/:slug`.

See `docs/operations/compatibility.md`.
