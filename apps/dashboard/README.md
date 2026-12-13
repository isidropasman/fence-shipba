# @immune/dashboard

Management dashboard (workstream F). Next.js App Router, React 19, plain CSS design system (`src/app/globals.css`), no component kit.

```bash
pnpm --filter @immune/dashboard dev        # http://localhost:4000
pnpm --filter @immune/dashboard build && pnpm --filter @immune/dashboard start
pnpm --filter @immune/dashboard typecheck
pnpm --filter @immune/dashboard test:smoke # Playwright; reuses a server on :4000 or starts `pnpm start`
```

## Configuration

Read server-side, from process env first and then the repo-root `.env.generated` written by `pnpm seed` (re-read when the file changes):

| Variable | Default | Use |
|---|---|---|
| `IMMUNE_CONTROL_PLANE_URL` | `http://localhost:4100` | control plane base URL |
| `IMMUNE_USER_TOKEN` | — | bearer token for every control-plane call |
| `IMMUNE_APP_ID` | first application | application selected by default (switcher stores a cookie) |
| `IMMUNE_DEMO_UNPROTECTED_URL` / `IMMUNE_DEMO_PROTECTED_URL` | `:4201` / `:4202` | links to the demo apps |
| `IMMUNE_DEMO_UNPROTECTED_CONTROL_URL` / `IMMUNE_DEMO_PROTECTED_CONTROL_URL` | `:4211` / `:4212` | demo scenario endpoints (`/__demo/*`) |

## Data flow

- Server components call the control plane through `src/lib/cp.ts` (`cpGet` / `cpList` / `cpJson`), which returns `Result<T, ApiFailure>`; pages render `Failure` / `Empty` states from it. Nothing is hardcoded: an empty list is an empty state that says what to do next.
- The browser never sees the token. Client components go through thin route handlers:
  - `/api/cp/v1/...` → control plane, token attached server-side; non-GET requests must be same-origin.
  - `/api/events?applicationId=` → pipes `GET /v1/events/stream` (SSE).
  - `/api/demo/{unprotected|protected}/__demo/...` → demo control ports.
- The dashboard has no login of its own: it acts as the seeded owner token. Do not expose port 4000 beyond localhost.

## Pages

`/` overview · `/applications`, `/applications/[id]`, `/applications/[id]/onboarding` · `/vulnerabilities` · `/behavior` · `/policies`, `/policies/[id]` · `/incidents`, `/incidents/[id]` · `/appclone` · `/integrations` · `/settings` · `/audit` · `/demo`.
