# Firewall demo in three acts

One page (`http://localhost:4000/demo/firewall`), one application (`examples/vercel-edge-target`), three ways of arriving at a firewall rule or at the decision not to write one:

1. **The code says what the application exposes.** CI publishes the endpoint manifest → Immune proposes "only these methods on this route" → a person approves → the rule is deployed.
2. **The traffic says who is misbehaving.** Logs arrive → the detector reports an unusual origin → a person approves → the origin is blocked at the edge.
3. **The funnel says how much is left for a person.** Every logged request is classified in three floors; the page shows the counts and the share that needs review.

Every rule is a DRAFT policy that goes through validate → submit → approve → enforce. Neither the manifest, the detector nor the funnel enforces anything by itself.

| Panel | What it is |
|---|---|
| Application | left: the target in a frame, or a link to it when it refuses framing |
| Firewall | centre: log sources, code inventory (last push, diff, proposed rules), rules proposed from traffic, funnel, and the real state of each rule at the firewall (`provider · status · rule id`) |
| Live logs | right: every batch ingested, every finding and every manifest received, over SSE |

Nothing on the page is hardcoded: every number comes from the control plane.

## What is real and what is not

| Mode | Requests | Log entries |
|---|---|---|
| `live --target <url>` | **Real** HTTP requests to a deployment you own | A **local mirror of the log drain**: for each real response the script posts the entry Vercel's drain would deliver (method, path, real status, user agent sent, real timestamp), signed with the drain secret |
| `baseline`, `attack` | None. **Synthetic**: every printed line starts with `[synthetic]` | Generated, with private and documentation addresses (`10.20.0.0/16`, `10.30.0.0/16`, `198.51.100.0/24`) |

Why a mirror: Vercel's Hobby plan has no log drains. With a Pro plan the mirror is replaced by the real drain pointed at the same ingest URL (Team Settings → Drains → Logs, custom endpoint = the ingest URL, signature secret = the drain secret, format NDJSON or JSON); nothing else changes.

The baseline warm-up is synthetic in both flows: the detector needs 12 closed windows of ordinary traffic before it reports anything, so `baseline` writes 14 windows with timestamps in the past. The detector, the proposals, the approvals and the firewall calls are the real code paths.

## Setup

### Start the stack

```bash
pnpm install && pnpm infra:up
./scripts/dev.sh            # migrates (through 0005_code_inventory_funnel_log_sources), seeds, runs control plane :4100 + worker
```

In a second terminal, the dashboard:

```bash
export IMMUNE_DEMO_TARGET_URL=https://immune-edge-target.vercel.app/api/products   # left panel
pnpm --filter @immune/dashboard dev      # http://localhost:4000/demo/firewall
```

`IMMUNE_DEMO_TARGET_URL` is the only way to choose what the left panel frames; the page takes nothing from its own URL. When the dashboard loads the page it requests that URL once: if the answer carries `X-Frame-Options` or a restrictive `frame-ancestors`, or cannot be reached, the panel shows an "Open in another tab" link instead of a blank frame. Either way it shows the status of that request and the last log line ingested.

### Register the drain

In the terminal that will show the traffic:

```bash
set -a; . ./.env.generated; set +a
eval "$(pnpm exec tsx scripts/demo-traffic.ts setup --window-seconds 30 --only-user-agent)"
```

This calls `POST /v1/integrations/vercel/log-drains` and exports `IMMUNE_DEMO_DRAIN_URL`, `IMMUNE_DEMO_DRAIN_SECRET` (returned once; it lives only in that shell) and `IMMUNE_DEMO_DRAIN_WINDOW_SECONDS`.

- `--window-seconds 30`: this drain's detector uses 30-second windows instead of the default 5 minutes, so a finding appears about half a minute after the burst. The package defaults are untouched; it is a parameter of this drain (10–3600).
- `--only-user-agent`: this drain proposes user-agent rules only. In `live` every request leaves from one machine, so a network or country rule would describe the operator, not the attacker. See "Why only the user-agent rule".

### Connect the Vercel project

Credentials come from your environment; never write them into the repository.

```bash
export VERCEL_TOKEN=…  VERCEL_PROJECT_ID=prj_…  VERCEL_TEAM_ID=team_…   # team id only for team projects
curl -sS -X POST "$IMMUNE_CONTROL_PLANE_URL/v1/integrations/vercel/connect" \
  -H "authorization: Bearer $IMMUNE_USER_TOKEN" -H 'content-type: application/json' \
  -d "{\"config\":{\"token\":\"$VERCEL_TOKEN\",\"projectId\":\"$VERCEL_PROJECT_ID\",\"teamId\":\"$VERCEL_TEAM_ID\",\"applicationId\":\"$IMMUNE_APP_ID\"}}"
curl -sS "$IMMUNE_CONTROL_PLANE_URL/v1/integrations/vercel/status" -H "authorization: Bearer $IMMUNE_USER_TOKEN"
```

Drop `teamId` from the body for a personal project. The status answer lists the permissions the token was seen to have. The centre panel then shows "Vercel Firewall connected".

## Act 1 — from the code to a method rule

`immune-inventory` reads the repository statically (nothing is installed or executed) and lists the HTTP endpoints it declares.

```bash
set -a; . ./.env.generated; set +a      # IMMUNE_API_KEY (agent key of this application), IMMUNE_APP_ID, IMMUNE_CONTROL_PLANE_URL
cd packages/repo-inventory
pnpm exec tsx src/cli.ts scan ../../examples/vercel-edge-target --out /tmp/manifest.json
pnpm exec tsx src/cli.ts publish /tmp/manifest.json \
  --commit "$(git rev-parse HEAD)" --ref refs/heads/main --repository your-org/vercel-edge-target
```

Output of a run against a local control plane:

```
scanned 10 files: 14 endpoints (auth required 0, unknown 14, none 0), 0 unresolved
published 14 endpoints (HTTP 201, attempt 1)
```

`publish` calls `POST /v1/applications/:id/code-inventory` with the application's agent key. The key is bound to one application: any other id answers 404, and a user token is not accepted on that route.

**In a pull request.** With `integrations/github-action` (see its `example-workflow.yml`) nothing is published on a PR: the job summary shows the endpoints the PR adds, removes or changes and the rules they would justify. The same table, from `pnpm exec tsx src/cli.ts rules /tmp/manifest.json --format markdown`:

```
| Rule | Route | Methods | Content types | Action | Review | Confidence |
| method-allowlist | `/api/login` | POST, OPTIONS |  | deny | no | medium |
| method-allowlist | `/api/invoices` | GET, HEAD, POST, OPTIONS |  | deny | no | medium |
| method-allowlist | `/api/products` | GET, HEAD, OPTIONS |  | deny | no | medium |
```

On a push to the default branch the Action publishes, which is the command above.

**On the page.** The right panel shows a `CODE` line; the centre panel's **Code inventory** shows the commit, the endpoints added, removed and changed by the last push, and one DRAFT per route:

```
Allow only POST, OPTIONS on /api/login            DRAFT   deny GET, HEAD, PUT, PATCH, DELETE   edge: vercel, cloudflare
Allow only GET, HEAD, POST, OPTIONS on /api/invoices   DRAFT   deny PUT, PATCH, DELETE          edge: vercel, cloudflare
```

The policy is a `deny` scoped to the route and to the methods the code does **not** declare, out of the closed list GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS (HEAD is allowed wherever GET is; OPTIONS is always allowed, so CORS preflights keep working). `/api/not-found` accepts every method, so it appears under "recommendations that cannot be deployed" with the reason, and no policy is created.

Click **Approve and enforce** on `/api/login`. As in act 2, deploying to the firewall is a second, separate approval (**Approve firewall deployment**); then the rule shows `vercel · active` with its id. Check it:

```bash
curl -si -X DELETE https://immune-edge-target.vercel.app/api/login | head -1     # 403, without x-reached-app
curl -si -X POST   https://immune-edge-target.vercel.app/api/login | head -1     # answered by the application
```

**When the code changes.** Publish a manifest where `/api/login` also declares `GET`: the enforcing rule is **not** modified. It is marked "Out of date with the code" with the reason, and a replacement DRAFT (which supersedes it when enforced) appears next to it with its own approve button. A route that disappears from the code withdraws its unapproved draft and flags an active rule the same way. Publishing the same manifest twice creates nothing new.

What is never turned into a block: endpoints resolved with low confidence, anything the scanner suggested only logging for, and every rule of a truncated scan. They are listed as recommendations with the reason.

## Act 2 — from the traffic to an origin rule

### Baseline, then the live attack

```bash
pnpm exec tsx scripts/demo-traffic.ts baseline --quiet     # synthetic, past timestamps; centre panel: "baseline 13/12 windows"
pnpm exec tsx scripts/demo-traffic.ts live --target https://immune-edge-target.vercel.app
```

`live` runs three phases and prints one line per real request, saying whether it reached the application (`x-reached-app: 1`, see `examples/vercel-edge-target/README.md`) or was answered before it:

1. ordinary navigation with browser user agents (`/api/health`, `/api/products`, `/api/invoices`, …);
2. after waiting for a detector window to start, a burst with the user agent `immune-demo-scanner/1.0` on sensitive and missing paths (`/.env`, `/.git/config`, `/wp-login.php`, `/api/admin/users`, …), with ordinary navigation alongside;
3. after the window ends, a few ordinary requests. The detector evaluates a window when later traffic arrives, so this is when the terminal prints `control plane proposed a rule for user-agent immune-demo-scanner` and the centre panel shows the DRAFT proposal with its window, observed and baseline figures.

Defaults: 30 + 60 + 15 requests at 4 per second, about a minute. Limits enforced by the script: at most 300 requests per run, at most 5 per second, and only `https://*.vercel.app` targets (plus the single host named in `DEMO_ALLOWED_HOST`, for a server of your own).

The scanner user agent is deliberately not the name of a real tool: a 403 for it can only come from the rule this demo deploys, not from the platform's own bot rules. `--scanner-user-agent` changes it.

### Approve, and see the block

Click **Approve and enforce** on the user-agent proposal. The page runs validate → submit → approve → enforce through the API, the same calls a reviewer would make. Deploying to the firewall is its own authority decision (`apply-external-waf-policies`, ask-first by default): the rule shows `vercel · pending-approval` with an **Approve firewall deployment** button, then `vercel · active` with the rule id.

In Vercel: **Project → Firewall → Rules**. Rules deployed by Immune are named `immune-<policy id>-…`.

Run the same command again:

```bash
pnpm exec tsx scripts/demo-traffic.ts live --target https://immune-edge-target.vercel.app
```

The scanner lines now read `403  answered before the app (no x-reached-app)` next to browser lines at `200  reached the app`. The mirrored 403s keep arriving in the right panel, and the proposal's "seen in N windows" counter goes up instead of a second proposal appearing.

## Why only the user-agent rule

- **Network.** The mirror runs on the client side and cannot see the address Vercel would log, and it does not ask a third party for it. Mirrored entries carry the placeholder `192.0.2.1` (TEST-NET-1, RFC 5737) unless you pass `--client-ip`. Whatever the address, every request in `live` shares it, so a network rule would cover the ordinary navigation too.
- **Country.** `live` sends no country data, and country only exists when the control plane has a geo table (`IMMUNE_GEO_RANGES*`).
- A drain registered with `--only-user-agent` never proposes network or country rules: those findings are counted as `suppressed` in the batch summary and nothing is created for them. This is what keeps the flow from ending with a rule that blocks the operator's own address or country.
- If you register the drain without `--only-user-agent`, approve only the user-agent proposal.

## Without Vercel: the synthetic flow

No deployment and no Vercel account needed. Skip step 3.

```bash
# Optional country labels for the generator's ranges (a local table, not a geolocation database), before ./scripts/dev.sh:
echo "IMMUNE_GEO_RANGES_FILE=$(pwd)/scripts/demo-geo-ranges.synthetic.json" >> .env

set -a; . ./.env.generated; set +a
eval "$(pnpm exec tsx scripts/demo-traffic.ts setup)"      # default 5-minute windows, every origin kind
pnpm exec tsx scripts/demo-traffic.ts baseline --quiet    # 14 past windows of generated ordinary traffic
pnpm exec tsx scripts/demo-traffic.ts attack              # generated scanner burst from 198.51.100.0/24, then a little ordinary traffic
```

After `attack` the terminal reports the proposals and the centre panel shows them as DRAFT: one for the network, one for the user agent (`sqlmap`), and one for the country when the geo table is loaded. Proposals marked "Needs review" (the detector suggested a challenge or logging only, and Immune can only deny) ask for confirmation before enforcing. With no firewall connected an enforced rule shows "No firewall connected: this rule exists only in Immune" and its `external` list stays empty: nothing is deployed anywhere.

Do not connect a real project for this flow unless you mean it: the country proposal would block every visitor from that country. The network proposal names a documentation range and affects nobody.

## Act 3 — reading the funnel

The **Funnel** block classifies every request the log source delivered. It counts; it blocks nothing and creates no policy.

| Floor | What it decides | Reads as |
|---|---|---|
| 1 · signatures and bans | known probes (`/.env`, `/wp-login.php`, scanner user agents, injection patterns in path and query) and addresses banned after repeating them | noise that needs nobody |
| 2 · application profile | the request names a route and method the application has (**expected**), or does not (`unknown-endpoint`, `unexpected-method`) | what the application is, against what was asked of it |
| 3 · to a person | what the first two floors cannot settle (a route seen too rarely to be in a learned profile, for instance) | the queue: `review` and the % of the total |

The badge next to the total says where the profile came from:

- `profile: code <commit> · N routes · complete` — the manifest of act 1. A route outside it is `unknown-endpoint` at floor 2.
- `profile: learned from logs · partial` — no manifest was published, so the profile is what the logs showed often enough. An unknown route that the application answered goes to review instead of being called unknown.

A batch of 60 lines shaped like this application, sent to a control plane that already holds the manifest of act 1, was classified as:

```
floor 1   5 blocked     probe.dotfile 1 · ban.active 4
floor 2   46 expected · 9 flagged     unexpected-method 5 (DELETE /api/login) · unknown-endpoint 4 (/api/internal/debug)
floor 3   0 review · 0.0%
```

The same numbers are in `GET /v1/integrations/vercel/log-drains/:id/funnel` (cumulative, the last windows, the profile origin and the last requests sent to review with their `/24`), and each batch line in the SSE stream carries its own summary.

How to read it honestly:

- "N rules cannot trigger with this source" lists what the funnel cannot evaluate here: a log line carries no request content type or body size, so those two floor-3 rules are always zero. A zero there does not mean nothing happened.
- With the code profile, anything the scanner does not list is `unknown-endpoint`: pages, static assets and routes of frameworks it does not read. The synthetic `baseline`/`attack` generator uses the routes of an imaginary shop (`/productos`, `/carrito`…), so against this application's manifest all of its ordinary traffic lands there (4,520 of 4,920 in a local run, the other 400 at floor 1). That is the funnel being right about a mismatch, not a result.
- `expected` means "a route and method the application has". `/api/admin/users` requested by the scanner in act 2 is expected: the funnel does not know who is allowed to ask.

## Qué NO resuelve una regla de firewall (what a firewall rule does not solve)

Measured in `tests/benchmark-real/REPORT.md` (OWASP Juice Shop v17, run of 2026-12-13, 823 attack and 2,280 legitimate requests; "before" is a small generic rule set at a lab edge, "after" adds the rules Immune derives). Regenerate with `pnpm --filter @immune/benchmark-real bench`; the report is the source of these numbers.

| | Before | After |
|---|---:|---:|
| Attacks blocked | 240/823 (29.2%) | 706/823 (85.8%) |
| Attacks that succeeded, of those verifiable | 45/402 | 18/402 |
| Legitimate requests blocked | 0/2280 | 6/2280 (0.3%) |

What stayed at zero, with every rule applied:

| Category | Blocked after | Succeeded after |
|---|---:|---:|
| broken-authorization | 0/27 | 9/9 |
| business-logic | 0/18 | 6/6 |
| sqli-login | 21/24 (unchanged) | 3/24 |

- **Broken authorization and business logic** use valid endpoints, valid methods and valid data. A rule on method, path, origin or user agent cannot tell them from a customer. In the funnel they are `expected`. They need a fix in the application or a control that sees identity and state.
- **Payloads the signatures do not know.** The three SQL injections that got through before still got through after: Immune's derived rules are about routes, methods and origins, not about payload content.
- **Methods say which verbs exist, not who may use them.** Requests with a method the endpoint does not have were all stopped (method-abuse 30/30, the 3 successful ones gone). The same request with an allowed method is a different category, and it is the one above.
- **A learned allowlist has a long tail.** The 6 legitimate requests blocked were all rarely used functions missing from the learned profile (`GET /api/Deliverys`, `GET /api/Feedbacks/`, `GET /rest/track-order/…`). A manifest from code avoids that for what the scanner reads, and has the opposite gap for what it does not.
- **Bans by IP and network** did most of the work (502 of the 706) in a lab where no legitimate user shares an address with an attacker. Behind a NAT or a mobile carrier that cost is real and is not measured there.
- The report's own limits apply: a lab proxy rather than a Vercel or Cloudflare firewall, rules applied without the human approval the product requires, synthetic legitimate traffic, and an attack corpus written by the same team as the rules.

## Things to know

- A window is evaluated when later traffic arrives. If nothing arrives, the worker's `log-drain-window-close` job closes it about two minutes after the drain goes quiet.
- `attack` writes into the last complete window. Run twice inside one window, the second burst waits for that window to end.
- A later burst does not create new proposals while the first ones are open or enforcing; it raises their "seen in N windows" counter.
- `baseline` after `live` or `attack` is ignored: entries older than the previous window are dropped as late.
- Start over: revoke the policies (`POST /v1/policies/:id/revoke`, which also removes the firewall rule) and `DELETE /v1/integrations/vercel/log-drains/:id`, then run `setup` again. Deleting the drain erases its funnel counters. The manifest in force is replaced by the next `publish`.
- A manifest whose `generatedAt` is older than the one in force is recorded in the history as not applied and changes nothing.
- The funnel profile switches from learned to code on the first batch after a manifest is published; the cumulative counters are not recomputed.
- A Datadog log source (`POST /v1/integrations/datadog/log-sources`, pulled by the worker job `log-source-pull`) appears under **Log sources** with its provider, pull status and last error, feeds the same detector and has its own funnel at `GET /v1/integrations/datadog/log-sources/:id/funnel`. Its API and application keys are stored unencrypted in the database, like the Vercel token today; they are never returned by the API, logged, audited or sent over SSE.
