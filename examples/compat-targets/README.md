# compat-targets

Minimal apps the compatibility suite (`tests/compat`) copies into a throwaway directory, next to a freshly
installed framework version and the packed `@immune/node` tarball. They are not workspace packages and have
no `package.json` on purpose: the suite writes one per framework version.

Each framework has two entry points, one per integration path of the agent:

- `preload.cjs` / `next start`: CommonJS app, agent loaded with `node --require @immune/node/register` and
  configured through `IMMUNE_*` environment variables.
- `initialize.mjs` / `server.mjs`: ES module app that does `await import("@immune/node")` and calls
  `immune.initialize({...})` explicitly.

All of them expose the same four routes: `/api/ok`, `/api/restricted`, `/api/items/:id`, `/api/accounts/:slug`.

See `docs/operations/compatibility.md`.
