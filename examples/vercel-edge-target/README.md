# Edge target

Minimal Vercel project used to measure what a real Vercel Firewall lets through. It is a toy invoicing API:
no database, no secrets, no real data. Every response is synthetic and built in memory, and nothing is
stored between requests. It is **not** a vulnerable app: it is an inert target whose only job is to say
whether a request reached application code.

## Endpoints

| Route | Methods | Behaviour |
|---|---|---|
| `/api/health` | GET | `200 { ok: true, service: "immune-edge-target" }` |
| `/api/invoices` | GET, POST | list; `POST` takes JSON `{ customer: string, total: number > 0 }` → `201` (not stored), `422` otherwise |
| `/api/invoices/:id` | GET | one invoice (`inv_1001` … `inv_1005`), `404` otherwise |
| `/api/invoices/export` | GET | full synthetic export |
| `/api/login` | POST | JSON `{ username, password }`; `401` unless the test pair below |
| `/api/products` | GET | product list |
| `/api/admin/users` | GET | `403` unless the request carries `x-test-admin: 1` |
| anything else | any | `404` from `api/not-found.js` (catch-all rewrite in `vercel.json`) |

`HEAD` is answered wherever `GET` is. Any other method gets `405`; a JSON endpoint called with another
content type gets `415`, and malformed JSON gets `400`.

Test fixtures (documented on purpose, they protect nothing):

- login: `demo@example.test` / `demo-password-not-a-secret`
- admin header: `x-test-admin: 1`

## `x-reached-app`

Every response produced by application code carries `x-reached-app: 1`, including the app's own `401`,
`403`, `404`, `405` and `415`. A response without that header was answered before the app: by the firewall
or by the platform. The catch-all rewrite exists so that unknown paths (`/.env`, `/wp-login.php`, …) also
reach application code when nothing stops them, the way they do in an app with its own router.

## Deploy

```
cd examples/vercel-edge-target
vercel link          # once
vercel deploy --prod
```

Deployment protection must be off for the production URL (or the benchmark cannot reach it). Used by
`packages/enforcer-vercel/scripts/live-verify*.ts` and by `tests/benchmark-vercel`.
