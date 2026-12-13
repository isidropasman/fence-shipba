# Immune — cross-package contracts

Source of truth for types is code, not this file:
- `packages/policy-schema/src/index.ts` — Policy, BundledPolicy, PolicyProposal, PolicyBundle, SignedBundle, BehaviorProfile, EvaluationContext, Decision, field catalog, operators, lifecycle transitions.
- `packages/policy-engine/src/index.ts` — `validatePolicyStatic`, `compilePolicies`, `evaluate(set, ctx, hook, opts)`, `findConflicts`, `createRateLimiter`.
- `packages/security/src/index.ts` — `signBundle`, `verifyBundle`, `generateSigningKey` (ECDSA P-384 default, alg-agile, ML-DSA-87 when the runtime has it), `canonicalJson`, `pseudonymize`, `generateToken`, `hashToken`, `redact`.
- `packages/shared-types/src/index.ts` — BehavioralEvent, EnforcementRecord, agent<->control-plane DTOs, Incident/Quarantine state machines, Vulnerability, Exposure, AuthorityGrant, ProtectionStatus, VerificationJob, AuditEvent, scopes.

These four packages are done and tested. Extend them only additively (new optional fields / new exports); never rename or change existing semantics — seven other workstreams compile against them concurrently.

## Workstream ownership (do not write outside your directories)

| Stream | Owns |
|---|---|
| A runtime agent | `packages/node-agent`, `packages/instrumentation`, `packages/telemetry`, `packages/enforcer-sdk` (interface + LocalNodeEnforcer), `examples/express`, `examples/fastify`, `tests/performance` |
| B behavioral | `packages/behavioral-engine`, `packages/verification` (backtest + shadow reports), `tests/behavioral`, `tests/fixtures/behavior` |
| C vuln intel | `packages/vulnerability-intelligence`, `packages/application-inventory`, `packages/enforcer-cloudflare`, `packages/enforcer-vercel`, `packages/ai` (provider-independent LLM abstraction + agent roles) |
| D control plane | `apps/control-plane`, `apps/worker`, `packages/db`, `infrastructure/`, `docker-compose.yml`, `.env.example`, `scripts/` |
| E incident + interfaces | `packages/incident-engine`, `packages/integration-sdk`, `packages/integration-slack`, `packages/integration-github`, `apps/mcp-server` |
| F dashboard | `apps/dashboard` |
| G demo + appclone | `apps/demo-app`, `packages/appclone`, `infrastructure/sandbox`, `examples/authenticated-saas`, `tests/e2e`, `tests/security` |
| H docs | `docs/**` (except this file and SPEC.md), root `README.md`, root `*.md` engineering docs |

Root `package.json`, `pnpm-workspace.yaml`, `tsconfig.base.json`, `biome.json`, `CLAUDE.md`: orchestrator only. Do not `git commit`, `git add`, `git stash` or `git checkout` — the orchestrator commits. Add dependencies to your own package.json and run `pnpm install` from the repo root (retry once if it races another install). Never delete `node_modules` or `pnpm-lock.yaml`.

Every package: `name: @immune/<dir>`, `type: module`, `main/types/exports: ./src/index.ts`, scripts `typecheck: tsc -p tsconfig.json`, `test: vitest run --passWithNoTests`, tsconfig extends `../../tsconfig.base.json`. Copy `packages/security/package.json` as the template.

## Ports and local identities

| Thing | Value |
|---|---|
| Postgres | `postgres://immune:immune@localhost:55480/immune` (`DATABASE_URL`) |
| Redis | `redis://localhost:56380` (`REDIS_URL`) |
| Control plane | `http://localhost:4100` (`IMMUNE_CONTROL_PLANE_URL`) |
| Dashboard | `http://localhost:4000` |
| Demo app unprotected / protected | `:4201` / `:4202` |
| MCP server (streamable HTTP) | `:4300` (also stdio) |
| Local Slack test adapter (captures outgoing messages) | control plane exposes `GET /v1/integrations/slack/local-outbox` |

`pnpm seed` (stream D) creates org `demo`, a user, an application `demo-saas`, and writes `.env.generated` at the repo root with `IMMUNE_TENANT_ID`, `IMMUNE_APP_ID`, `IMMUNE_API_KEY` (agent key), `IMMUNE_USER_TOKEN` (owner, all scopes), `IMMUNE_MCP_TOKEN` (read + verification:request + restoration:request), `IMMUNE_SLACK_SIGNING_SECRET`. Everything else reads that file.

## Auth

`Authorization: Bearer <token>`. Prefix decides the principal: `immune_ak_` agent key (bound to one application; only the agent endpoints), `immune_ut_` user token (role + scopes), `immune_mcp_` MCP token (scopes; read-only unless write scopes granted; bound to tenant and an application allow-list). Stored as `hashToken()`; never the raw value. Cross-tenant lookups return 404.

## Agent-facing API (stream A consumes, stream D serves) — DTOs in shared-types

- `POST /v1/agents/register` AgentRegisterRequest → AgentRegisterResponse
- `GET  /v1/policy-bundles/current?applicationId=&after=<revision>` → 200 SignedBundle | 204 when nothing newer
- `POST /v1/policy-bundles/ack` BundleAck → 204
- `POST /v1/telemetry` TelemetryBatch → 202
- `POST /v1/agents/heartbeat` AgentHeartbeat → 204

The agent never calls the control plane on the request path. Bundle = full desired state for one application (every SHADOW/ENFORCING policy incl. quarantines, plus the approved BehaviorProfile). New bundle revision is cut whenever that desired state changes. `protectionPaused: true` makes the agent observe-only.

## Runtime agent behaviour (stream A)

- `@immune/node/register` (CJS `--require`) and `--import @immune/node/register` (ESM) patch `http.Server.prototype.emit('request')`; explicit `immune.initialize()`, `immune.wrapListener(fn)`, `immune.expressMiddleware()` fallbacks.
- Hooks: `request` at the listener (before the app sees it); `identity` when `immune.setIdentity()` is called; `operation` when `immune.recordBusinessEvent()` / `immune.protect(action, meta)` is called. `evaluate()` once per hook. Blocking at `identity`/`operation` throws an `ImmuneBlockedError` that the agent's error path turns into the generic response (and `protect()` returns a Result for apps that prefer not to throw).
- Blocked response: generic JSON `{"error":"request_blocked","requestId":...}`; 403 deny, 503 + `Retry-After` quarantine, 429 rate-limit, 401 + `WWW-Authenticate: StepUp` step-up. Never names the policy, CVE or reason.
- Session risk: `createSessionRiskScorer(profile)` from `@immune/behavioral-engine/runtime` (stream B) fed on every event; its `{level, score, signals}` fills `ctx.session`. No profile in the bundle → `session.*` fields are absent (policies needing them do not match).
- Body inspection: only if an active policy references `request.bodyKeys`; bounded tee (default 64 KiB, JSON only, key names only — never values), the app still receives the full untouched stream.
- Telemetry: bounded ring buffer, drop-oldest + counter, flush on interval with timeout + circuit breaker; identities pseudonymized in-process with `pseudonymKey`.
- Bundle cache persisted to `IMMUNE_CACHE_DIR` (default `.immune/`), verified again on load; last-known-good kept on any rejection.
- Failure modes (documented + configurable): telemetry fail-open always; policy evaluation error → fail-open + counter, except categories `endpoint-quarantine`/`incident-containment`, which fail-closed for their scope only.

## Behavioral engine (stream B)

Exports (pure, deterministic, no I/O besides parsers):
- `parseEvents(input, format: 'json'|'ndjson'|'csv'|'otlp') → { events: BehavioralEvent[], quality: IngestionQualityReport }`
- `discoverWorkflows(events) → WorkflowModel` (DFG nodes/edges with counts + probabilities, frequent sequences, entry points, per-role variants, durations)
- `buildBaseline(events, opts) → BehaviorProfile` (shape in policy-schema) + `compareBaselines(a, b)` + drift report
- `proposePolicies(model, profile, events) → PolicyProposal[]` (deterministic; evidence filled from the data)
- `@immune/behavioral-engine/runtime`: `createSessionRiskScorer(profile, opts) → { observe(event): SessionRisk, get(sessionId), size() }`, bounded LRU, time-decayed, `SessionRisk = { level: RiskLevel, score: 0..100, signals: {code, weight, detail}[], baselineConfidence }`. Must be dependency-light: it is bundled into the customer process.
- `packages/verification`: `backtest(policy, events, profile, labels?) → BacktestReport`, `summarizeShadow(enforcementRecords) → shadow report`.

## Vulnerability intelligence (stream C)

- `OsvSource`, `GhsaSource`, `NvdSource`, `KevSource`, `EpssSource` behind `AdvisorySource { name; fetchSince(cursor) → { advisories, nextCursor } }`; plus `FixtureSource` (replayed advisories, flagged `replayed: true`).
- `normalizeAdvisory`, `mergeVulnerability(existing, incoming)` (dedup by alias set, revision history), `matchInventory(vuln, dependencies) → match[]` (semver ranges), `assessExposure(vuln, match, appContext) → Exposure-ish`, `classifyMitigation(vuln, appContext) → { class, proposal?: PolicyProposal, limitations }` backed by a curated, reviewable mitigation-knowledge table (CWE/package → mitigation template). No template ⇒ `dependency-upgrade-required` / `no-reliable-mitigation`; never invent a rule.
- `packages/ai`: `LlmProvider { complete(req) → Result<…> }`, `AnthropicProvider` (env `ANTHROPIC_API_KEY`, model configurable, default `claude-opus-5-5`), `DeterministicLocalProvider` (clearly labelled test adapter), role prompts (threat research, behavioral analysis, policy synthesis, incident investigation, verification assistant), structured output validated with zod, untrusted-content fencing, token/cost budget. Everything must work with AI unavailable.
- `packages/enforcer-sdk` (stream A) defines `SecurityEnforcer`; stream C implements Cloudflare (Rulesets API custom rules, Immune-owned entrypoint rules tagged by ref prefix `immune:`) and Vercel (Firewall REST API) with capability discovery, translation that refuses unrepresentable policies, reconciliation, rollback, injected `fetch` for tests.

## Control plane (stream D) — user-facing API, all under `/v1`, cursor pagination `?limit=&cursor=` → `Page<T>`

`applications` (CRUD, `/:id/status` → ProtectionStatus, `/:id/install` → install snippet, `/:id/pause`, `/:id/resume`), `deployments`, `agents`, `inventory` (`POST /inventory/import` lockfile/SBOM), `endpoints`, `vulnerabilities` (`POST /vulnerabilities/ingest {source}`), `exposures`, `behavior` (`POST /behavior/import` multipart or JSON body `{format, data}` → quality report; `GET /behavior/quality`; `GET /behavior/sessions/anomalies`), `workflows`, `baselines` (`POST /baselines/build`, `/:id/promote`, `/:id/rollback`, `/compare`), `policies` (list/get/versions, `POST /policies` proposal, `/:id/validate`, `/:id/simulate` backtest, `/:id/submit`, `/:id/shadow`, `/:id/enforce`, `/:id/revoke`, `/:id/rollback`, `POST /policies/exceptions/translate {text}`), `policy-bundles` (history, per-agent distribution state), `approvals` (queue, `/:id/approve`, `/:id/reject`; bound to policy id + revision + action hash; single use), `incidents` (list/get/timeline, `/:id/transition`, `/:id/contain`, `/:id/remediation` remediation context), `quarantines` (create, get, `/:id/request-restoration`, `/:id/restore`), `verifications` (create/get), `integrations` (slack/github/cloudflare/vercel connect + status; `POST /integrations/slack/interactions`, `/integrations/slack/events`), `authority` (matrix get/put, grants list/revoke), `audit`, `events/stream` (SSE of security events for the dashboard), `healthz`, `readyz`, `metrics`, `openapi.json`.

Stream D writes `docs/architecture/API.md` with exact request/response shapes FIRST (within its first minutes), because streams E and F build against it.

Authority check is one function used by every consequential action: `authorize(tenant, app, action, context) → 'allowed' | 'needs-approval' | 'forbidden'`, deterministic, audited, with blast-radius limits. LLM output can only create DRAFT proposals.

## Incident engine (stream E)

`packages/incident-engine`: pure state machines over the transition tables in shared-types (`transitionIncident`, `transitionQuarantine`, restoration gate = all six checklist items), signal correlation / dedup key, remediation-context builder. Persistence via a `IncidentStore` interface that stream D implements with Postgres. Slack: Block Kit message builders, request signature + timestamp verification, interaction payload parsing, approval binding; `SlackClient` interface with `WebApiSlackClient` and `LocalOutboxSlackClient`. MCP server: official `@modelcontextprotocol/sdk`, the 13 tools from the spec, talks to the control plane over HTTP with the MCP token; write tools need explicit scopes and go through the same server-side authority checks.
