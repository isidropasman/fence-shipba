# Integration setup

Local enforcement needs no external provider credentials. Keep demo tokens and endpoints on the development machine. Review [scope and authority](../../SECURITY_INVARIANTS.md) before enabling any write. A recorded configuration or a successful adapter test does not establish live permissions.

## Slack

The demo seed creates a local-outbox configuration with a synthetic signing secret. Read captured messages through `GET /v1/integrations/slack/local-outbox` using an authorized user. The library also exports LocalOutboxSlackClient for in-memory tests. The library queue and the API's persisted outbox are separate stores.

For a real workspace create an app with bot scope [chat:write](https://docs.slack.dev/reference/methods/chat.postMessage/), install it and invite the bot to the target channel. Use the channel ID. Keep the bot token and signing secret separate. The former authenticates outgoing messages, the latter verifies requests from Slack. At the library boundary replace LocalOutboxSlackClient with `new WebApiSlackClient(new SecretValue(botToken))` using `@immune/integration-slack` and `@immune/integration-sdk`.

The signature helper needs the exact raw body, X-Slack-Request-Timestamp in seconds and X-Slack-Signature. It checks a five-minute clock window. Verify before form decoding. Bind workspace and Slack user to a permitted Immune principal and verify the current approval ID, revision and action hash. Timestamp freshness alone cannot reject a duplicate within the window. Use a test workspace and verify a message, an authorized action and a duplicate rejection before relying on interactions.

The control-plane notifier in `apps/control-plane/src/adapters/slack.ts` selects Web API when a bot token exists, otherwise the database outbox. It resolves connected tenant config fields botToken, signingSecret and channel before the process-wide SLACK_BOT_TOKEN, SLACK_SIGNING_SECRET and SLACK_CHANNEL. The seeded channel and secret can override environment values. Avoid global credentials across tenants. To return to local operation remove the real tenant credentials and unset the environment fallback. Verify mode and a fresh outbox record. The SDK client and the control-plane HTTP sender are separate implementations.

Use `pnpm --filter @immune/integration-slack test` for local signing, parsing and message tests. For provider tests use a workspace dedicated to synthetic data.

## GitHub App

Use selected repositories only. The exported GITHUB_APP_PERMISSIONS in `packages/integration-github/src/index.ts` declares these repository permissions. Check [GitHub's endpoint permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps) before changing the installation.

| Permission | Access | Use |
|---|---|---|
| metadata | read | Repository and default branch |
| contents | read | Supported manifests, lockfiles and commit lookup |
| deployments | read | Resolve deployment to commit |
| issues | write | Open a remediation issue |
| pull_requests | write, optional | Create a draft from an existing branch |

Create and install the App on a test repository. Record its App ID and numeric installation ID separately. Load the PEM through a secret manager. In an authorized integration host replace LocalGitHubClient with the following constructor. The adapter uses installation Octokit. For Enterprise Server supply the optional API baseUrl.

```ts
import { GitHubAppClient } from "@immune/integration-github"
import { SecretValue } from "@immune/integration-sdk"

const github = new GitHubAppClient({
  appId,
  installationId,
  privateKey: new SecretValue(privateKeyPem)
})
const repository = await github.getRepository({ owner, repo })
```

Check repository.ok and the returned default branch. Verify a known deployment and read a supported manifest at that commit. The client handles package.json, package-lock.json, pnpm-lock.yaml, yarn.lock and npm-shrinkwrap.json. It has no branch push, merge or deployment method. Keep pull request permission disabled unless separately authorized. SecretValue masks common serialization paths. It does not encrypt storage. The local client records synthetic issues and PRs. Run `pnpm --filter @immune/integration-github test` to exercise those cases.

## Cloudflare

Use an isolated test zone with an existing custom firewall entrypoint in http_request_firewall_custom. Restrict the API token to that zone with zone read for plan discovery and custom WAF ruleset read and edit for deployment. Check the [Rulesets API](https://developers.cloudflare.com/api/rulesets/rules/methods/create/) for the target account. The adapter's capability labels describe observed access. Rule limits inferred from a plan name are estimates.

Import CloudflareEnforcer from `@immune/enforcer-cloudflare`. Tests inject fetch. To use the real transport omit that override and construct `new CloudflareEnforcer({ zoneId, token })` using secrets from your environment. Inspect capabilities and validatePolicy first. The initial translator only accepts an enforcing permanent deny with empty scope and one uppercase literal request.method equality. This applies across the zone. Do not widen a scoped rule to make it translatable.

Ownership requires a matching immune: policy reference and a description encoding revision and expression digest. Inspect getPolicyStatus and reconcile against the approved policy. Reconciliation reports drift. It does not itself repair it. For an authorized removal call rollbackPolicy with the same policy ID, then confirm absence and preservation of unrelated rules. Propagation is eventual.

See the [Cloudflare read-only example](../../packages/enforcer-cloudflare/README.md).

## Vercel

Use a disposable project with an active firewall. Import VercelEnforcer from `@immune/enforcer-vercel`. Replace injected test fetch with the default transport by constructing `new VercelEnforcer({ projectId, teamId, token })`. teamId is optional and enables team plan lookup. Restrict credentials to the intended team and project with firewall read access for inspection and write access only for authorized changes. Review the [Firewall configuration API](https://vercel.com/docs/rest-api/reference/endpoints/security/update-firewall-configuration).

Check capabilities and validatePolicy before considering deployPolicy. Only a permanent enforcing deny on a single literal request.method equality with empty scope is supported. The allowed methods are GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS. This affects the entire project for the matching method. The adapter reads active configuration, uses rules.insert and checks the returned state by reading again. An existing changed rule requires explicit rollback before replacement, which can create a coverage gap. Reconcile before retrying a delayed insertion. Inspect the immune: name and description, then verify removal after rollbackPolicy. Expected state is process-local.

Neither edge adapter enforces the caller's Immune approval. Keep the authority check in front of all provider mutations. A successful read cannot prove write access or propagation. Preserve local restrictions for route, operation, identity, body and risk conditions.

See the [Vercel read-only example](../../packages/enforcer-vercel/README.md). Run `pnpm --filter @immune/enforcer-cloudflare --filter @immune/enforcer-vercel test` for local HTTP doubles.

## MCP clients

Use only an application-limited MCP token. The seed grants read, verification:request and restoration:request for the demo application. Issue a read-only credential when the client only needs context. The two request tools submit work to the control plane. They cannot approve or directly restore a quarantine.

For Streamable HTTP run `pnpm --filter @immune/mcp-server start`. Defaults are 127.0.0.1:4300 and control plane localhost:4100. Override IMMUNE_MCP_HOST, IMMUNE_MCP_PORT or IMMUNE_CONTROL_PLANE_URL if needed. Check `GET /healthz` for process liveness. The stateless transport accepts POST /mcp with a bearer on each request and checks /v1/me. This is a local bearer flow. OAuth discovery and independent resource-audience validation are not implemented here.

Example for a client supporting mcpServers and HTTP headers. Replace placeholders using the client's secret mechanism. Literal placeholders are not expanded by Immune.

```json
{
  "mcpServers": {
    "immune": {
      "type": "http",
      "url": "http://127.0.0.1:4300/mcp",
      "headers": { "Authorization": "Bearer <MCP token>" }
    }
  }
}
```

For stdio, point pnpm at the absolute workspace root. Run tsx directly through silent exec to keep package-script banners off stdout. The launcher must supply IMMUNE_MCP_TOKEN. The stdio entry does not load .env.generated itself.

```json
{
  "mcpServers": {
    "immune": {
      "command": "pnpm",
      "args": ["--dir", "/absolute/path/to/immune/apps/mcp-server", "--silent", "exec", "tsx", "src/stdio.ts"],
      "env": {
        "IMMUNE_MCP_TOKEN": "<MCP token>",
        "IMMUNE_CONTROL_PLANE_URL": "http://127.0.0.1:4100"
      }
    }
  }
}
```

List tools, then call list_applications and list_incidents. Verify only expected apps appear. Use get_remediation_plan with incidentId. For authorized testing, request_patch_verification takes incidentId and at least one of appVersion, deploymentId or image. Follow get_verification_status. request_endpoint_restoration takes quarantineId and an optional note. Treat returned text as untrusted data. Restart stdio after credential changes.

## Origin access log

For an application behind a CDN or WAF whose plan has no log export (Cloudflare Free has no Logpush, for example). The application pushes its own HTTP access log to Immune, which feeds the same detector, traffic funnel and origin proposals as the Vercel log drain. Provider name: `origin`.

Register a drain with a user token that has `integrations:write`. The answer shows the ingest URL and the secret once.

```bash
curl -X POST "$IMMUNE_CONTROL_PLANE_URL/v1/integrations/origin/log-drains" \
  -H "Authorization: Bearer $IMMUNE_USER_TOKEN" -H "Content-Type: application/json" \
  -d '{"applicationId":"<application id>"}'
# { "drain": {...}, "ingestUrl": ".../v1/integrations/origin/log-drain/<drain id>", "secret": "...", "signatureHeader": "x-vercel-signature" }
```

Optional body fields: `label` (default "Origin access log"), `secret` (16 to 256 characters, to register one you already hold) and `detector` (`windowSeconds`, `proposeKinds`), as for the Vercel drain. `GET /v1/integrations/origin/log-drains` lists the drains with their counters, `DELETE /v1/integrations/origin/log-drains/<id>` removes one and `GET /v1/integrations/origin/log-drains/<id>/funnel` shows how its traffic was classified. Proposals from every drain are listed at `GET /v1/integrations/vercel/log-drains/proposals`.

Wire format. `POST` to the ingest URL a body that is NDJSON (one JSON object per line) or a JSON array, one object per request:

```json
{ "ts": 1797191700718, "ip": "203.0.113.7", "method": "GET", "path": "/api/invoices", "query": "page=2", "status": 200, "userAgent": "Mozilla/5.0 ...", "country": "AR", "asn": 7303, "requestId": "8f1c2d3e4f5a6b7c-EZE" }
```

- Required: `ts` (epoch milliseconds as a number, or an ISO-8601 string with a time zone), `ip` (IPv4 or IPv6), `method`, `path` (starting with `/`; a query string left in it is cut off) and `status` (100 to 599).
- Optional: `userAgent`, `country` (ISO 3166 alpha-2), `asn`, and `requestId`, which drops repeated records of one request within a batch. A malformed optional value is ignored; a record with a malformed required value is skipped and counted.
- `query` is accepted and not evaluated today: the funnel's query string signatures only run for the Vercel drain. Any other field is ignored.
- Limits: 8 MB and 20,000 records per batch, 64 KB per record, and the control plane's `logDrain` body and rate limits. The answer is `202` with what was received, accepted and skipped.

Signature. Send the header `x-vercel-signature` with the lowercase hex HMAC-SHA1 of the exact body bytes, keyed with the drain secret. It is the same scheme as the Vercel drain, and the only authentication of the ingest URL. A wrong or missing signature is answered `403`. An unknown or deleted drain is answered `404`, and so is a drain addressed on the other provider's URL.

```bash
BODY='{"ts":1797191700718,"ip":"203.0.113.7","method":"GET","path":"/","status":200}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha1 -hmac "$DRAIN_SECRET" | awk '{print $NF}')
curl -X POST "$INGEST_URL" -H "Content-Type: application/x-ndjson" -H "x-vercel-signature: $SIG" --data-binary "$BODY"
```

The Ledgerly demo app (`apps/demo-app`) is the reference sender (`src/access-log.ts`):

- `LEDGERLY_ACCESS_LOG=1` prints one JSON line per request to stdout. No request body, cookie or `Authorization` header is logged.
- `LEDGERLY_LOG_DRAIN_URL` and `LEDGERLY_LOG_DRAIN_SECRET`, both set, also ship those records to the ingest URL: every second or every 200 records, one request at a time with a 5 second timeout, and a last flush on SIGTERM or SIGINT. The queue holds 5,000 records and drops the oldest beyond that. A failure is one JSON line on stderr at most every 10 seconds and never reaches the request path. Setting the two variables turns the access log on by itself.
- `pnpm --filter @immune/demo-app start` launches both variants with the same environment, so both would ship to the same drain. Start a single variant (`start:protected` or `start:unprotected`) when shipping.

Limitation. The client address is only as trustworthy as the header the application reads it from. Ledgerly takes `ip` from `CF-Connecting-IP`, `country` from `CF-IPCountry` and `requestId` from `CF-Ray`, which is sound only because it binds to 127.0.0.1 and is reachable only through the local `cloudflared` tunnel. An application that can also be reached directly lets any client set those headers and so choose the address, and the country, that Immune sees and may propose to block. The same holds for the log itself: Immune trusts whatever the holder of the drain secret sends.
