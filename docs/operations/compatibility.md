# Compatibility

What `@immune/node` is supported on, and how much of that is proven by a test that actually ran.

## Support window

| Dimension | Supported |
| --- | --- |
| Node.js | 20 (>= 20.11), 22, 24 |
| Express | 4, 5 |
| Fastify | 4, 5 |
| Next.js | 14, 15 (App Router route handlers) |

Pinned in the repository:

- `engines.node: ">=20.11"` in the root `package.json` and in `packages/node-agent/package.json` (the only
  published package). `tsup` builds it with `target: "node20"`.
- `packageManager: "pnpm@10.33.2"` in the root `package.json`; CI installs that exact pnpm through
  `pnpm/action-setup`.
- `.nvmrc` is `22`, the version used for development.

## How it is checked

`tests/compat` (`@immune/tests-compat`) is a Vitest suite that does not trust the workspace:

1. `global-setup.ts` runs `pnpm pack` on `packages/node-agent` (which builds `dist`) and hands the tarball to
   every test.
2. For each framework version, `src/sandbox.ts` creates a throwaway directory under the OS temp dir, copies the
   minimal app from `examples/compat-targets/<framework>`, and runs
   `npm install <tarball> <framework>@<major>`. Nothing is added to the workspace or the lockfile. The suite
   needs network access to the npm registry.
3. Each app is started twice on an ephemeral port, once per integration path:
   - **preload-cjs**: CommonJS app, `node --require @immune/node/register`, configured with `IMMUNE_*`
     environment variables. For Next this is `next start` under the preload.
   - **esm-initialize**: ES module app that does `await import("@immune/node")` and calls
     `immune.initialize({...})`. For Next this is a custom `server.mjs`.
4. A local control plane (`src/control-plane.ts`, real signed bundle, zod-validated payloads) publishes one
   `endpoint-quarantine` policy for `/api/restricted`. The test sends real HTTP requests and asserts:
   - the framework major that npm resolved is the requested one;
   - the registration inventory reports the framework with its installed version;
   - `GET /api/ok` reaches the framework handler;
   - `GET /api/restricted` answers 503 `request_blocked` without running the handler, and an enforced record
     reaches the control plane;
   - telemetry contains `/api/ok`, `/api/items/:id` and `/api/restricted` with their status codes;
   - `GET /api/accounts/acme` is reported with the route template of the framework.

`tarball.test.ts` installs the tarball alone and checks the file list, that no runtime dependency is pulled,
that `require("@immune/node")` and `import "@immune/node"` both load and expose the public API, that
`@immune/node/register` resolves and preloads with `--require` and `--import`, and that the CJS and ESM
builds share one agent when both are loaded in the same process.

A failing combination fails the suite with the framework version, the path and the Node version in the
message. Combinations are not removed from the matrix to make it pass.

Run it: `pnpm test:compat` (from the root). It is not part of `pnpm test`: it needs the registry and takes
about a minute with a warm npm cache.

## What has actually run

"Local" is one machine, macOS arm64, Node v22.23.4, on 2026-12-13. "CI" means the job exists in
`.github/workflows/ci.yml`; **the workflow has never been executed**, so those cells are definitions, not
results.

| Combination | Node 20 | Node 22 | Node 24 |
| --- | --- | --- | --- |
| Express 4 (4.22.3), preload-cjs and esm-initialize | CI, not run | **Local: pass** | CI, not run |
| Express 5 (5.3.0), preload-cjs and esm-initialize | CI, not run | **Local: pass** | CI, not run |
| Fastify 4 (4.29.1), preload-cjs and esm-initialize | CI, not run | **Local: hooks and blocks; route template fails** | CI, not run |
| Fastify 5 (5.12.9), preload-cjs and esm-initialize | CI, not run | **Local: hooks and blocks; route template fails** | CI, not run |
| Next 14 (14.2.35), preload-cjs | CI, not run | **Local: hooks and blocks; inventory fails** | CI, not run |
| Next 14 (14.2.35), esm-initialize | CI, not run | **Local: pass** | CI, not run |
| Next 15 (15.5.29), preload-cjs | CI, not run | **Local: hooks and blocks; inventory fails** | CI, not run |
| Next 15 (15.5.29), esm-initialize | CI, not run | **Local: pass** | CI, not run |
| Tarball: `require` + `import` + register preload | CI, not run | **Local: pass** | CI, not run |
| `pnpm typecheck`, `pnpm lint` | CI, not run | **Local: pass** | CI, not run |
| `pnpm test` (whole workspace) | CI, not run | not run as part of this change | CI, not run |

Framework versions are whatever `npm` resolved for the major on the day of the run; they move with the
registry.

## Known incompatibilities found by the suite

Both leave the suite red on purpose until the agent is fixed.

1. **Fastify 4 and 5: no route template.** A request to `/api/accounts/acme` is reported as
   `/api/accounts/acme`, not `/api/accounts/:slug`. `frameworkRoute` in `packages/node-agent/src/index.ts`
   reads `routeOptions.url` from the raw `IncomingMessage`, but Fastify only exposes `routeOptions` on its own
   request object. Numeric and hex segments are still collapsed to `:id` by `normalizeRoute`, so
   `/api/items/42` is fine; named, non-numeric parameters are not, and policies scoped to a Fastify route
   template with such a parameter will not match. Express 4 and 5 report the template correctly.
2. **Next 14 and 15 under `next start` with the preload: empty framework inventory.** The agent registers
   with `frameworks: []`. `inventory()` in `packages/instrumentation/src/inventory.ts` starts from
   `process.argv[1]`, which is `node_modules/next/dist/bin/next`, so it inventories Next's own package instead
   of the application. Observation and blocking work; the control plane just does not learn that the app runs
   Next, nor its dependencies. The custom-server path reports `next` with its version.

Not an incompatibility, a documented limit: for Next the agent has no source of route templates, so dynamic
segments are reported as the normalized path (`/api/accounts/acme`).

## Not verified

- Anything on Node 20 or Node 24: defined in CI only.
- The CI workflow itself (action SHAs were written from memory and are marked `verificar` in the file).
- Linux: local runs were on macOS.
- Next Pages Router, Next middleware/edge runtime, `next dev`, HTTPS and HTTP/2 servers.
- Type resolution of the published package for CommonJS consumers under `moduleResolution: node16`. The
  `exports` map points both conditions at `dist/index.d.ts`, although `dist/index.d.cts` is shipped.
