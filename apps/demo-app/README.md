# Ledgerly — Immune demo application

A small authenticated invoicing SaaS with **synthetic data only**, started twice from the same code:

| Instance | App | Control (`/__demo/*`) | Immune |
|---|---|---|---|
| unprotected | `http://localhost:4201` | `http://localhost:4211` | not loaded |
| protected | `http://localhost:4202` | `http://localhost:4212` | `NODE_OPTIONS="--require @immune/node/register"` |

```bash
pnpm --filter @immune/demo-app start              # both instances (affected build 2.3.0)
pnpm --filter @immune/demo-app start:unprotected
pnpm --filter @immune/demo-app start:protected    # reads IMMUNE_API_KEY / IMMUNE_APP_ID from ../../.env.generated (pnpm seed)
pnpm --filter @immune/demo-app start:fixed        # protected instance running the remediated build (FIXED=1, 2.3.1)
```

Both servers bind `127.0.0.1` (override with `HOST`). The scenario drivers refuse any non-loopback target.

## Builds

| Build | `FIXED` | `IMMUNE_APP_VERSION` | `IMMUNE_DEPLOYMENT_ID` |
|---|---|---|---|
| affected | `0` | `2.3.0` | `ledgerly-2.3.0-affected` |
| fixed | `1` | `2.3.1` | `ledgerly-2.3.1-fixed` |

## Test identities

`<role>@<tenant>.test` with role ∈ `accountant | admin | support | viewer` and tenant ∈ `acme | globex` (app tenant ids `tenant-acme`, `tenant-globex`). Password for all: `ledgerly-demo`. `POST /login {email,password}` → `{ token, sessionId, user }`; send `Authorization: Bearer <token>`.

## Application routes

Route names and business actions match the behavioral fixture (`tests/fixtures/behavior/generate.ts`).

| Route | Roles | Business action (`immune.recordBusinessEvent`) |
|---|---|---|
| `POST /login` | — | `login` |
| `GET /me` | any | — |
| `GET /invoices` | any | `list` |
| `GET /invoices/:id` | any | `view` |
| `GET /invoices/preview` | any | `preview` |
| `POST /invoices/export` `{ tenantId? }` | accountant, admin | `export` (sensitivity `high`) |
| `GET /tickets/:id` | support, admin | `ticket` |
| `GET /settings` | admin | `settings` |
| `PUT /settings` (JSON, deep-merged) | admin | `settings-update` |
| `GET /healthz`, `GET /` | — | — |

Integration seam: `src/immune.ts` calls `immune.setIdentity()` after authentication and `immune.recordBusinessEvent()` before each operation. Without the agent preloaded both are no-ops.

## Controlled weaknesses (this local app only)

- **Demo A** — `lodash@4.17.11` (pinned) is affected by **GHSA-jf85-cpcp-j695 / CVE-2019-10744** (prototype pollution in `defaultsDeep`, fixed in 4.17.12; confirmed against `api.osv.dev`). `PUT /settings` runs `defaultsDeep` over the request body. The controlled test sends the advisory's documented body `{"constructor":{"prototype":{"ledgerlyDemoMarker":true}}}` and reads `marker.polluted` from `/__demo/status` (a property nothing in the app reads). `POST /__demo/reset` removes it. Matching defensive policy: deny on `PUT /settings` when `request.bodyKeys` `intersects` `["__proto__","constructor","prototype"]`.
- **Demo B** — no code flaw: the anomalous-session driver uses valid test credentials with an unusual sequence (no listing step), machine-speed enumeration with misses and repeated bulk exports.
- **Demo C** — the affected build's `POST /invoices/export` trusts `tenantId` from the body. `FIXED=1` enforces the tenant boundary (403). `counters.crossTenantExports` / `crossTenantRecordsDisclosed` in `/__demo/status` keep the record of what was already disclosed: quarantine stops future requests, it does not undo these.

## Scenario endpoints (control port)

CORS is open (`*`) so the dashboard `/demo` page can call them. All `POST` bodies are optional JSON. One scenario at a time per instance (`409 { error: "scenario_running" }`).

| Method + path | Body | Response |
|---|---|---|
| `GET /__demo/status` | | `{ app: { name, variant, baseUrl, appVersion, deploymentId, fixed, lodashVersion }, immune: { loaded, agent }, marker: { key, polluted }, counters: { requests, logins, exportsTotal, crossTenantExports, crossTenantRecordsDisclosed, settingsUpdates, blockedByImmune }, activeSessions, running, lastScenario }` |
| `GET /__demo/scenarios` | | `{ items: { id, method, path, demo, summary }[] }` |
| `POST /__demo/reset` | | `{ reset: true, status }` — reseeds data, clears sessions, counters and the Demo A marker |
| `POST /__demo/scenarios/legit-traffic` | `{ sessions?: 1..200 (12), seed?, thinkMs?: 0..2000 (25) }` | `{ scenario, variant, result: { sessions, requests, unexpected: {path,status}[], blockedByImmune } }` |
| `POST /__demo/scenarios/legit-check` | | `result: { pass, steps: { name, ok, status, detail? }[] }` |
| `POST /__demo/scenarios/prototype-pollution` | | `result: { advisory, httpStatus, blockedByImmune, markerBefore, markerAfter, reproduced }` |
| `POST /__demo/scenarios/anomalous-session` | `{ reads?: 1..300 (45), exports?: 1..20 (4) }` | `result: { sessionId, requests, statuses, firstInterventionAt, exportsAttempted, exportsSucceeded, recordsExported }` |
| `POST /__demo/scenarios/cross-tenant-export` | | `result: { httpStatus, violated, disclosedRecords, blockedByImmune, retryAfter, unaffectedEndpointStatus }` |

`blockedByImmune` is true only for the agent's generic `{"error":"request_blocked"}` response (403 / 503 / 429 / 401).

## Container image (AppClone)

```bash
pnpm --filter @immune/demo-app docker:build   # builds dist/server.cjs + @immune/node, then ledgerly-demo:2.3.0
```

The image runs as a non-root user, contains only synthetic data and the built agent, and needs no network. See `packages/appclone` and `infrastructure/sandbox/README.md`.
