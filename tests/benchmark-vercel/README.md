# @immune/benchmark-vercel

Before/after measurement against a real firewall. *Before* is the Vercel project of
`examples/vercel-edge-target` as deployed, with the platform's default protection and none of our rules.
*After* is the same project with the rules Immune derives for that app, deployed through `VercelEnforcer`.
Both arms replay the same seeded traffic. It complements the local Juice Shop benchmark, which uses our own
proxy; here the enforcement point is Vercel's.

Nothing in this package holds a result: `REPORT.md` and `results/*.json` only exist after a live run.

## Run it

1. Deploy the target (once, or after changing it):

   ```
   cd examples/vercel-edge-target
   vercel link
   vercel deploy --prod
   ```

2. Run the benchmark from the repository root:

   ```
   VERCEL_TOKEN=...            # firewall read/write on the project
   VERCEL_PROJECT_ID=prj_...
   VERCEL_TEAM_ID=team_...     # omit for a personal account
   VERCEL_TEST_URL=https://<project>.vercel.app
   pnpm --filter @immune/benchmark-vercel bench
   ```

   It prints progress, then writes `tests/benchmark-vercel/results/<timestamp>.json` and
   `tests/benchmark-vercel/REPORT.md`. Exit code `0` means measured and rolled back cleanly, `1` a failed
   run or a rollback that could not be confirmed, `2` a refused configuration.

3. If a run is interrupted (or exits saying the rollback is not clean), remove the rules:

   ```
   pnpm --filter @immune/benchmark-vercel bench:rollback
   ```

| Variable | Default | |
|---|---|---|
| `BENCH_REQUESTS` | `300` | requests per arm (max 1000) |
| `BENCH_RPS` | `4` | ceiling on requests per second, probes included (max 10) |
| `BENCH_SEED` | `1307` | traffic seed |
| `BENCH_MAX_RULES` | provider limit | deploy at most this many policies, in priority order |
| `BENCH_PROPAGATION_TIMEOUT_MS` | `90000` | how long to wait for rules to take effect, and to clear |
| `BENCH_ALLOWED_HOST` | unset | the only host accepted, for a custom domain |

With the defaults a run sends 600 measured requests plus a few dozen probes and takes about three minutes.
The credentials are read from the environment and handed to `VercelEnforcer`; they are never printed and
never written to the results.

## What a run does

1. Refuses unless `VERCEL_TEST_URL` is an `https` origin whose host ends in `.vercel.app` (or equals
   `BENCH_ALLOWED_HOST`), and unless `GET /api/health` there answers as `immune-edge-target`.
2. Checks with `getPolicyStatus` that none of the benchmark's policies is already on the project.
3. **Before arm**: sends the plan and records, per request, the status and whether the response carried
   `x-reached-app` (application code ran) or was a firewall answer.
4. Deploys the policies with `deployPolicy` and polls one probe per policy until the edge stops all of
   them twice in a row. That is the deploy-to-effect time.
5. **After arm**: the same plan.
6. In a `finally`: rolls back every derived policy, checks each is `absent`, and waits until the app
   answers `200` and no probe is stopped any more.

## Traffic (`src/traffic.ts`)

Half legitimate, half attack, split evenly between categories and shuffled with the seed.

- Legitimate: health check, invoice list, invoice detail, export, invoice creation, login (one in five
  with a mistyped password), product list, admin console with the test header. Browser user agents.
- Attack: sensitive file probes (`/.env`, `/.git/config`, `/wp-login.php`, …), unknown routes
  (`/api/v0/…`, `/api/graphql`, …), undeclared methods on real routes, login brute force, repeated admin
  access without the header, unexpected content types on JSON endpoints, and a scanner user agent.

The target is inert, so none of this does anything beyond producing a status code.

## Policies (`src/rules.ts`)

Derived from the endpoint manifest in `src/app-manifest.ts` (to be replaced by the output of
`@immune/repo-inventory` when it exists), in deployment priority order:

| Policy | Blocks |
|---|---|
| `bench-vercel-sensitive-paths` | well-known dotfile, CMS and admin-tool paths that are not in the manifest |
| `bench-vercel-scanner-ua-nikto` | any request whose user agent contains `Nikto` |
| `bench-vercel-methods-post-put-patch-delete` | those methods on the five GET-only endpoints |
| `bench-vercel-methods-put-patch-delete` | those methods on `/api/invoices` |
| `bench-vercel-methods-get-put-patch-delete` | those methods on `/api/login` |

Five rules do not fit every plan: the enforcer reports a limit of 3 on Hobby. The run deploys as many as
the budget allows, in the order above, and the report lists the ones left out.

Known limits of this arm, restated with the measured numbers in every `REPORT.md`:

- No rule by IP, CIDR, country or AS number. The whole run leaves from the operator's address, so such a
  rule would block all of it or none.
- Brute force, admin access and unexpected content types have no rule: the enforcer translates no rate
  limit, no identity and no header other than the user agent.
- Unknown routes are only stopped when they are on the well-known list; the rule language has no "not in
  the manifest".

## Tests

```
pnpm --filter @immune/benchmark-vercel test
```

`test/fake-vercel.ts` is one local server that plays both sides: the firewall configuration API (reached
through the `fetch` injected into `VercelEnforcer`) and the edge in front of the example's real handlers,
loaded from `examples/vercel-edge-target/api`. It applies the stored rules with a propagation delay and
answers blocked requests the way the firewall does.
