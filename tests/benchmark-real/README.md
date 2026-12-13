# @immune/benchmark-real

Attacks and protects a real application on this machine and measures what gets through, twice: with a
generic static rule set ("before") and with the rules Immune derives from the access logs ("after").
The last run's numbers are in [`REPORT.md`](./REPORT.md); the full data in `results/<timestamp>.json`.

The default target is [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately
vulnerable training application, in Docker and published on loopback only.

**This sends attack traffic.** The benchmark refuses a target that is not loopback unless
`--i-own-this-target` is passed. Use it only against a system you are authorized to test.

## Run

```bash
pnpm install
pnpm --filter @immune/benchmark-real bench     # needs Docker; about 3 minutes
pnpm --filter @immune/benchmark-real test      # fast, no Docker: proxy, rules, metrics, both arms on a fake app
```

`bench` is not part of `pnpm test`. It writes `results/<timestamp>.json`, rewrites `REPORT.md`, leaves the
raw access logs and the labelled request records in `.run/<timestamp>/` (git-ignored), and removes the
container when it ends.

| Flag | Default | |
|---|---|---|
| `--seed <n>` | `20261213` | Traffic plan seed. |
| `--rate <n>` | `120` | Global cap, requests per second. |
| `--port <n>` | `4702` | Port of the lab edge proxy. |
| `--upstream <url>` | `http://127.0.0.1:4701` | Target. Implies `--no-docker`. |
| `--profile <file>` | Juice Shop | Module that default-exports a `TrafficProfile`. |
| `--no-docker` | | Do not start or restart the container: the target is already running. |
| `--keep-up` | | Leave the container running at the end. |
| `--i-own-this-target` | | Allow a non-loopback `--upstream`. |

Ports: Juice Shop on `127.0.0.1:4701`, edge proxy on `127.0.0.1:4702`, tests on `4705`–`4707`.

## What runs

```
traffic generator ──► edge proxy :4702 ──► Juice Shop :4701
 (labels stay here)    │ rules → 403
                       └─► access log (Vercel Log Drain NDJSON) ──► Immune loop ──► derived rules ─┐
                              ▲                                                                    │
                              └────────────────── applied to the proxy ("after" only) ◄────────────┘
```

Each arm: recreate the container, a learning phase with legitimate traffic only, then a measurement phase
with legitimate and attack traffic mixed. Same seed in both arms.

- **Before**: the proxy applies `src/generic-rules.ts` and nothing else. Immune's loop still reads the log
  and classifies, but applies nothing. That rule set is a small local approximation written for this
  benchmark. It is not a commercial WAF, not the OWASP Core Rule Set and not the managed ruleset of Vercel
  or Cloudflare.
- **After**: the same generic rules, plus what `src/immune-loop.ts` derives from the log: an endpoint
  allowlist from the profile `@immune/traffic-funnel` learns in the learning phase, IP bans from the
  funnel's failure counter, and network / user-agent denies from the `@immune/log-drain` detector.
  **They are applied automatically.** In the product each one is a proposal that goes through validation
  and human approval; the benchmark skips that, and the report says so.

Pieces:

| File | |
|---|---|
| `src/edge.local-adapter.ts` | Local stand-in for the customer's edge firewall. Loopback only. Takes the client address from `x-sim-client-ip`, which only a lab adapter may do. |
| `src/edge-rules.ts`, `src/generic-rules.ts` | Rule evaluation and the "before" rule set, as data. |
| `src/traffic.ts` | Seeded generator, rate limiter, per-request records. `legit` / `attack` and the category exist only in those records; no request carries them. |
| `src/profiles/juice-shop.ts` | Legitimate shopper sessions and the attack corpus for Juice Shop. |
| `src/immune-loop.ts` | Log → funnel + detector → rules. |
| `src/arm.ts`, `src/bench.ts` | One arm; the two arms plus Docker and output. |
| `src/metrics.ts`, `src/report.ts` | Metrics from the records, and `REPORT.md`. |

## Metrics

Per arm and per attack category: attack requests blocked and reaching the application, legitimate
requests blocked, precision, recall, time from the first attack request to the first rule applied in
reaction to traffic, requests per funnel floor and the share sent to review.

Attack success is reported only where the response proves it (a login that returns a token, another
user's data in the body, a file served). Everywhere else the report says `no medido`. Nothing is estimated.

## Another application

1. Run it locally, reachable over plain HTTP.
2. Write a traffic profile: a module that default-exports a `TrafficProfile` (`src/traffic.ts`).
   `learning(seed)` returns legitimate sessions only; `measurement(seed)` returns legitimate and attack
   sessions. Both must depend only on the seed. Give every session a simulated client IP, keeping attack
   and legitimate sources apart, and set `succeeded` on the attack steps whose outcome the response shows.
   `src/profiles/juice-shop.ts` is the reference; `test/fake-shop.ts` is a minimal one.

   ```ts
   // tests/benchmark-real/my-profile.ts
   import type { Session, TrafficProfile } from "./src/traffic";

   const shopper = (index: number): Session => ({
     id: `shopper-${index}`,
     label: "legit",
     category: "shopper",
     client: { ip: `10.20.${index}.5`, userAgent: "Mozilla/5.0 …" },
     startAtMs: index * 200,
     async run({ send }) {
       await send({ method: "GET", path: "/" });
       await send({ method: "POST", path: "/api/login", json: { user: "…", password: "…" } });
     },
   });

   const profile: TrafficProfile = {
     name: "my app",
     learning: () => Array.from({ length: 40 }, (_, index) => shopper(index)),
     measurement: () => [/* shoppers + attack sessions */],
   };
   export default profile;
   ```

3. Run it. Without Docker the benchmark cannot reset the application between arms, so restore its state
   yourself if the comparison needs it (the report records `restartedBetweenArms: false`).

   ```bash
   pnpm --filter @immune/benchmark-real bench --upstream http://127.0.0.1:3000 --profile ./my-profile.ts
   ```

   `--profile` is resolved from `tests/benchmark-real`.

The learned profile needs each endpoint seen 5 times from 3 clients (`DEFAULT_LEARNER_CONFIG`), so the
learning phase has to exercise what real users do. Whatever it misses becomes a false positive in the
"after" arm, which is what that number is there to show.

## Limits

`REPORT.md` ends with the list that applies to the run. The main ones: the "before" arm is not a real
product; the edge is a local proxy, and the derived rules were not translated to a real Vercel or
Cloudflare firewall; rules were auto-approved; client IPs are simulated; the attack corpus is bounded and
written by the same people as the rules.
