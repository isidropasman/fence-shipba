# Three-panel firewall demo

Attack an application, watch its logs arrive, and watch the firewall rule get proposed, approved and deployed.

logs (Vercel log drain) → detector (`@immune/log-drain`) → DRAFT policy proposal with evidence → a person approves → the rule is deployed to the connected Vercel Firewall → the attack traffic is answered at the edge.

| Panel | What it is |
|---|---|
| Application | left panel of `http://localhost:4000/demo/firewall`: the target in a frame, or a link to it when it refuses framing |
| Firewall | centre panel: proposals with their evidence, an approve button, and the real state of each rule at the firewall (`provider · status · rule id`) |
| Live logs | right panel: every batch the control plane ingested and every finding, over SSE. The terminal running `scripts/demo-traffic.ts` shows the same requests from the client side |

Nothing on the page is hardcoded: every number comes from the control plane.

## What is real and what is not

| Mode | Requests | Log entries |
|---|---|---|
| `live --target <url>` | **Real** HTTP requests to a deployment you own | A **local mirror of the log drain**: for each real response the script posts the entry Vercel's drain would deliver (method, path, real status, user agent sent, real timestamp), signed with the drain secret |
| `baseline`, `attack` | None. **Synthetic**: every printed line starts with `[synthetic]` | Generated, with private and documentation addresses (`10.20.0.0/16`, `10.30.0.0/16`, `198.51.100.0/24`) |

Why a mirror: Vercel's Hobby plan has no log drains. With a Pro plan the mirror is replaced by the real drain pointed at the same ingest URL (Team Settings → Drains → Logs, custom endpoint = the ingest URL, signature secret = the drain secret, format NDJSON or JSON); nothing else changes.

The baseline warm-up is synthetic in both flows: the detector needs 12 closed windows of ordinary traffic before it reports anything, so `baseline` writes 14 windows with timestamps in the past. The detector, the proposals, the approvals and the firewall calls are the real code paths.

## 1. Start the stack

```bash
pnpm install && pnpm infra:up
./scripts/dev.sh            # migrates (0004_log_drains), seeds, runs control plane :4100 + worker
```

In a second terminal, the dashboard:

```bash
export IMMUNE_DEMO_TARGET_URL=https://immune-edge-target.vercel.app/api/products   # left panel
pnpm --filter @immune/dashboard dev      # http://localhost:4000/demo/firewall
```

`IMMUNE_DEMO_TARGET_URL` is the only way to choose what the left panel frames; the page takes nothing from its own URL. When the dashboard loads the page it requests that URL once: if the answer carries `X-Frame-Options` or a restrictive `frame-ancestors`, or cannot be reached, the panel shows an "Open in another tab" link instead of a blank frame. Either way it shows the status of that request and the last log line ingested.

## 2. Register the drain

In the terminal that will show the traffic:

```bash
set -a; . ./.env.generated; set +a
eval "$(pnpm exec tsx scripts/demo-traffic.ts setup --window-seconds 30 --only-user-agent)"
```

This calls `POST /v1/integrations/vercel/log-drains` and exports `IMMUNE_DEMO_DRAIN_URL`, `IMMUNE_DEMO_DRAIN_SECRET` (returned once; it lives only in that shell) and `IMMUNE_DEMO_DRAIN_WINDOW_SECONDS`.

- `--window-seconds 30`: this drain's detector uses 30-second windows instead of the default 5 minutes, so a finding appears about half a minute after the burst. The package defaults are untouched; it is a parameter of this drain (10–3600).
- `--only-user-agent`: this drain proposes user-agent rules only. In `live` every request leaves from one machine, so a network or country rule would describe the operator, not the attacker. See "Why only the user-agent rule".

## 3. Connect the Vercel project

Credentials come from your environment; never write them into the repository.

```bash
export VERCEL_TOKEN=…  VERCEL_PROJECT_ID=prj_…  VERCEL_TEAM_ID=team_…   # team id only for team projects
curl -sS -X POST "$IMMUNE_CONTROL_PLANE_URL/v1/integrations/vercel/connect" \
  -H "authorization: Bearer $IMMUNE_USER_TOKEN" -H 'content-type: application/json' \
  -d "{\"config\":{\"token\":\"$VERCEL_TOKEN\",\"projectId\":\"$VERCEL_PROJECT_ID\",\"teamId\":\"$VERCEL_TEAM_ID\",\"applicationId\":\"$IMMUNE_APP_ID\"}}"
curl -sS "$IMMUNE_CONTROL_PLANE_URL/v1/integrations/vercel/status" -H "authorization: Bearer $IMMUNE_USER_TOKEN"
```

Drop `teamId` from the body for a personal project. The status answer lists the permissions the token was seen to have. The centre panel then shows "Vercel Firewall connected".

## 4. Baseline, then the live attack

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

## 5. Approve, and see the block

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

## Things to know

- A window is evaluated when later traffic arrives. If nothing arrives, the worker's `log-drain-window-close` job closes it about two minutes after the drain goes quiet.
- `attack` writes into the last complete window. Run twice inside one window, the second burst waits for that window to end.
- A later burst does not create new proposals while the first ones are open or enforcing; it raises their "seen in N windows" counter.
- `baseline` after `live` or `attack` is ignored: entries older than the previous window are dropped as late.
- Start over: revoke the policies (`POST /v1/policies/:id/revoke`, which also removes the firewall rule) and `DELETE /v1/integrations/vercel/log-drains/:id`, then run `setup` again.
