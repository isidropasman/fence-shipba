# @immune/control-plane

Fastify API on `:4100`. Route contract: `docs/architecture/API.md` (the "Implementation notes and deviations" section at the end lists where the server is more specific than the tables).

## Run it locally

```bash
./scripts/dev.sh              # infra + migrate + seed + control plane + worker, foreground; Ctrl-C stops both
./scripts/dev.sh --no-worker  # control plane only (every route still works; scheduled jobs do not run)
./scripts/dev.sh --no-seed    # keep the credentials already in .env.generated
```

What the script does, in order:

1. `docker compose up -d --wait` — Postgres 16 on `55480`, Redis 7 on `56380`, waits for both healthchecks.
2. `pnpm --filter @immune/db migrate` — applies `infrastructure/migrations`.
3. `pnpm --filter @immune/db seed` — creates the demo tenant, application, signing key and three tokens, and writes `.env.generated` at the repo root (`IMMUNE_TENANT_ID`, `IMMUNE_APP_ID`, `IMMUNE_API_KEY`, `IMMUNE_USER_TOKEN`, `IMMUNE_MCP_TOKEN`, `IMMUNE_SLACK_SIGNING_SECRET`). Re-seeding replaces the previous seed tokens, so anything holding the old ones must reload the file.
4. Loads `.env` (optional, see `.env.example`) and `.env.generated`, then starts `pnpm --filter @immune/control-plane start` and `pnpm --filter @immune/worker start`.

Each step can be run by hand with the same commands.

```bash
set -a; . ./.env.generated; set +a
curl -s localhost:4100/readyz
curl -s -H "authorization: Bearer $IMMUNE_USER_TOKEN" localhost:4100/v1/me
curl -sN -H "authorization: Bearer $IMMUNE_USER_TOKEN" localhost:4100/v1/events/stream
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | `postgres://immune:immune@localhost:55480/immune` | Postgres |
| `REDIS_URL` | `redis://localhost:56380` | Event fan-out between instances and the worker queue. Set to empty to run without Redis: events are then delivered in-process only. |
| `PORT` / `HOST` | `4100` / `127.0.0.1` | Listen address |
| `IMMUNE_CONTROL_PLANE_URL` | `http://localhost:4100` | Public URL advertised in install snippets and the OpenAPI document |
| `IMMUNE_BUNDLE_TTL_SECONDS` | `86400` | Validity of a signed policy bundle |
| `IMMUNE_RETENTION_EVENTS_DAYS` / `IMMUNE_RETENTION_AUDIT_DAYS` | `30` / `365` | Retention stamped on new rows (see `infrastructure/README.md`) |
| `LOG_LEVEL` | `info` | pino level |
| `IMMUNE_PLATFORM_OPERATORS` | empty | Comma-separated user ids allowed to rotate the (global) signing keys and to ingest inline advisories into the (global) catalogue. The seed writes the demo owner's id into `.env.generated`. Empty = nobody. |
| `IMMUNE_EXTERNAL_SYNC_WAIT_MS` | `8000` | How long a request waits for the customer's firewall API (Vercel / Cloudflare) before answering; the call continues in the background. |

## Slack

Without credentials, notifications go to a Postgres-backed outbox (`src/adapters/slack.local-adapter.ts`), readable at `GET /v1/integrations/slack/local-outbox`. Nothing leaves the machine.

To send to a real workspace, connect the integration for the tenant:

```bash
curl -X POST localhost:4100/v1/integrations/slack/connect \
  -H "authorization: Bearer $IMMUNE_USER_TOKEN" -H 'content-type: application/json' \
  -d '{"config":{"botToken":"xoxb-…","signingSecret":"…","channel":"#security","approverSlackUserIds":"U123,U456"}}'
```

`SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET` and `SLACK_CHANNEL` in the environment act as the fallback for tenants with no stored config. Approvals arriving from Slack buttons are only accepted with a valid request signature and from a user listed in `approverSlackUserIds`.

## External firewalls (Vercel, Cloudflare)

Connect the customer's firewall and Immune mirrors every ENFORCING policy the provider can express exactly as a rule there (and removes it when the policy stops enforcing). Contract and states: "External firewall enforcement" in `docs/architecture/API.md`; code: `src/services/external-enforcement.ts`.

```bash
curl -X POST localhost:4100/v1/integrations/vercel/connect \
  -H "authorization: Bearer $IMMUNE_USER_TOKEN" -H 'content-type: application/json' \
  -d '{"config":{"token":"…","projectId":"prj_…","teamId":"team_…","applicationId":"'$IMMUNE_APP_ID'"}}'
curl -s -H "authorization: Bearer $IMMUNE_USER_TOKEN" localhost:4100/v1/integrations   # live capabilities, never the token
```

Cloudflare takes `{"token","zoneId","applicationId"?}`. Deployment is gated by the `apply-external-waf-policies` authority (default ask-first: an approval is created instead of a rule).

## Engines

Behavioral, verification, vulnerability and AI packages are loaded lazily through `src/adapters/engines.ts` and their output is re-validated before use. If a package is not installed the affected routes report it (`503 unavailable`, or `provider: "unavailable"` for exception translation) and everything else keeps working.

## Tests

```bash
pnpm --filter @immune/control-plane test   # needs `pnpm infra:up`; each run creates and drops its own database
pnpm --filter @immune/worker test
```
