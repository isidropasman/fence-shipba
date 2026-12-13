# Fence control plane — HTTP API

Base URL `http://localhost:4100`. Served by `apps/control-plane` (stream D). Types named in `code` without a definition here are exported by `@fence/shared-types` or `@fence/policy-schema`. Timestamps are epoch milliseconds (numbers). All bodies are JSON unless stated.

## Conventions

**Auth** — `Authorization: Bearer <token>`. Prefix decides the principal:

| Prefix | Principal | May call |
|---|---|---|
| `fence_ak_` | agent key, bound to one application | only the "Agent-facing" routes |
| `fence_ut_` | user token: role + scopes | everything under "User-facing"; effective scopes = token scopes ∩ role scopes |
| `fence_mcp_` | MCP token: scopes + application allow-list | same routes as a user token, limited to its scopes and allow-listed applications (others → 404) |

Role → max scopes: `owner`,`admin` all; `security` all except `authority:write`,`integrations:write`; `developer` `read`,`verification:request`,`restoration:request`; `viewer` `read`. `verification:report` is never effective on an MCP token, whatever scopes the token was issued with.

**Platform operators** — signing keys and the advisory catalogue are shared by every tenant. Actions that write them (`POST /v1/policy-bundles/keys/rotate`, inline `advisories` on `POST /v1/vulnerabilities/ingest`) require a user token whose user id is listed in the control plane's `FENCE_PLATFORM_OPERATORS` (comma-separated); a tenant `owner` is not enough → 403 `forbidden`. The seed script lists the seeded demo owner in `.env.generated` for local development.

Every route below lists the scope it needs. Missing/invalid token → 401. Valid token without the scope → 403. A resource of another tenant (or outside an MCP allow-list) → **404**, never 403.

**Errors** — `ApiError`: `{ "error": { "code", "message", "requestId", "details"? } }`.

| HTTP | code |
|---|---|
| 400 | `validation_failed` (details = zod issues) |
| 401 | `unauthorized` |
| 403 | `forbidden` (missing scope), `authority_forbidden` (authority matrix says `never` or blast-radius limit exceeded; details `{action, reason}`) |
| 404 | `not_found` |
| 409 | `conflict`, `illegal_transition` (details `{from,to,allowed}`), `approval_already_decided`, `approval_binding_mismatch`, `approval_expired`, `checklist_incomplete` (details `{missing: string[]}`), `idempotency_conflict` |
| 413 | `payload_too_large` |
| 429 | `rate_limited` (`Retry-After` header) |
| 503 | `unavailable` |

**Request id** — send `X-Request-Id` or one is generated; echoed in the response header and in errors.

**Pagination** — list routes take `?limit=` (1–200, default 50) `&cursor=` and return `Page<T>` = `{ items: T[], nextCursor: string | null }`, newest first unless stated.

**Idempotency** — every mutating user-facing route accepts `Idempotency-Key: <≤128 chars>`. Same key + same principal + same method/path + same body within 24 h replays the stored response (header `Idempotent-Replay: true`). Same key with a different body → 409 `idempotency_conflict`.

**Rate limit** — per token, default 600 req/min user/MCP, 6000 req/min agent keys.

**Authority outcome** — consequential actions run through `authorize()`. When the answer is `needs-approval` the route returns **202** with `{ "status": "pending-approval", "approval": Approval, ... }` instead of performing the action; when `forbidden` → 403 `authority_forbidden`.

## Unauthenticated

| Route | Response |
|---|---|
| `GET /healthz` | `200 { status: "ok", uptimeSeconds }` |
| `GET /readyz` | `200 { status: "ready", checks: { postgres: "ok", redis: "ok"\|"down" } }` / `503` when Postgres is down (Redis down = still ready, degraded) |
| `GET /metrics` | Prometheus text |
| `GET /v1/openapi.json` | OpenAPI 3.1 document |
| `POST /v1/integrations/slack/interactions` | Slack-signed (`X-Slack-Signature`, `X-Slack-Request-Timestamp`), `application/x-www-form-urlencoded` with `payload=`; `200 { ok: true, text }` |
| `POST /v1/integrations/slack/events` | Slack-signed JSON; answers `url_verification` with `{ challenge }`, otherwise `200 { ok: true }` |
| `POST /v1/integrations/vercel/log-drain/:drainId` | Vercel log drain delivery (NDJSON or JSON array). Authenticated by `x-vercel-signature` (hex HMAC-SHA1 of the raw body with the drain's secret); a bearer token is ignored. `202 IngestSummary`; see "Log drains" |

## Agent-facing (agent key)

| Route | Request | Response |
|---|---|---|
| `POST /v1/agents/register` | `AgentRegisterRequest` | `200 AgentRegisterResponse` |
| `GET /v1/policy-bundles/current?applicationId=&after=<revision>&agentId=` | — (`agentId` optional; when present the bundle is recorded as `distributed` to that agent) | `200 SignedBundle` \| `204` when no revision > `after` |
| `POST /v1/policy-bundles/ack` | `BundleAck` | `204` |
| `POST /v1/telemetry` | `TelemetryBatch` | `202 { accepted: { events, enforcement, endpoints }, droppedEvents }` |
| `POST /v1/agents/heartbeat` | `AgentHeartbeat` | `204` |
| `POST /v1/applications/:id/code-inventory` | `CodeInventoryPublishSchema` of `@fence/repo-inventory/contract`: the endpoint manifest of a commit, sent by CI (`fence-inventory publish`, `integrations/github-action`). Unknown top-level keys refused; at most `FENCE_CODE_INVENTORY_MAX_BODY_BYTES` (2 MB). The key must belong to `:id`; any other application answers 404 | `201 { publishId, applied, commit, endpoints, unresolved, diff, proposals }`. See "Code inventory". |

`applicationId` must equal the key's application, and `agentId` must be an agent of that application, else 404. Body limit 8 MiB.

## User-facing

`GET /v1/me` (any token) → `{ kind: "user"|"mcp", tenantId, userId|null, role|null, scopes: TokenScope[], applicationIds: string[] | null }`.

### Applications — `read` / write = `integrations:write`

```ts
Application = { id, tenantId, name, slug, environment: string, protectionPaused: boolean, createdAt, updatedAt }
```

| Route | Request | Response |
|---|---|---|
| `GET /v1/applications` | | `Page<Application>` |
| `POST /v1/applications` | `{ name, slug?, environment? }` | `201 { application: Application, agentKey: string }` (key shown once) |
| `GET /v1/applications/:id` | | `Application` |
| `PATCH /v1/applications/:id` | `{ name?, environment? }` | `Application` |
| `DELETE /v1/applications/:id` | | `204` |
| `GET /v1/applications/:id/status` | | `ProtectionStatus & { applicationId, protectionPaused, agents: { live, stale, offline }, activeBundleRevision: number\|null, enforcingPolicies, shadowPolicies, activeQuarantines, openIncidents }` |
| `GET /v1/applications/:id/install` | | `{ applicationId, controlPlaneUrl, packageName: "@fence/node", env: Record<string,string>, commands: { install, commonjs, esm }, snippet: string }` (`FENCE_API_KEY` is a placeholder; use `/agent-keys`) |
| `POST /v1/applications/:id/agent-keys` | `{ label? }` | `201 { id, key, label, createdAt }` |
| `POST /v1/applications/:id/pause` | `{ reason? }` | `{ application, bundleRevision }` (authority: none; scope `policies:write`; ships `protectionPaused: true`) |
| `POST /v1/applications/:id/resume` | | `{ application, bundleRevision }` |

### Deployments, agents, inventory, endpoints — `read`

```ts
Deployment = { id, tenantId, applicationId, externalId: string, appVersion: string|null, gitCommit: string|null, containerImage: string|null, firstSeenAt, lastSeenAt, agentCount }
Agent = { id, tenantId, applicationId, deploymentId: string|null, instanceId, agentVersion, runtime: {name,version,platform,arch}, moduleSystem, frameworks: {name,version?}[], capabilities: string[], unsupported: string[],
          status: "live"|"stale"|"offline", activeBundleRevision: number, bundleStale: boolean, protectionPaused: boolean, queueDepth: number, droppedEventsTotal: number, evalP50Us: number|null, evalP99Us: number|null, registeredAt, lastSeenAt }
InventoryItem = { id, applicationId, deploymentId: string|null, name, version, ecosystem: "npm", direct: boolean|null, source: "runtime"|"lockfile"|"sbom", firstSeenAt, lastSeenAt }
Endpoint = { id, applicationId, method, route, hits: number, contentTypes: string[] (request content types observed by agents), firstSeenAt, lastSeenAt, sensitivity: Sensitivity|null, quarantined: boolean }
```

`status`: `live` = heartbeat/telemetry within 90 s, `stale` within 10 min, else `offline`.

| Route | Response |
|---|---|
| `GET /v1/deployments?applicationId=` | `Page<Deployment>` |
| `GET /v1/deployments/:id` | `Deployment` |
| `GET /v1/agents?applicationId=&status=` | `Page<Agent>` |
| `GET /v1/agents/:id` | `Agent` |
| `GET /v1/inventory?applicationId=&source=&q=` | `Page<InventoryItem>` |
| `POST /v1/inventory/import` (`integrations:write`) `{ applicationId, format: "package-lock"\|"cyclonedx"\|"dependencies", data: object\|string }` | `201 { imported: number, source: "lockfile"\|"sbom", exposuresCreated: number }`. CycloneDX purls (`pkg:nuget/...`, `pkg:composer/...`, …) set the dependency ecosystem, so platform components match platform advisories; npm everywhere else |
| `GET /v1/endpoints?applicationId=` | `Page<Endpoint>` (most hits first) |

### Vulnerabilities and exposures

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/vulnerabilities?q=&knownExploited=` | `read` | | `Page<Vulnerability>` |
| `GET /v1/vulnerabilities/:id` | `read` | | `Vulnerability & { exposures: Exposure[] }` (exposures of the caller's tenant) |
| `POST /v1/vulnerabilities/ingest` | `integrations:write` (+ platform operator when `advisories` is present) | `{ source: "osv"\|"ghsa"\|"nvd"\|"kev"\|"epss"\|"fixture", advisories?: unknown[] }` (`advisories` = inline raw advisories, normalized by the source's parser) | `{ source, ingested, updated, exposuresCreated, replayed: boolean, engine: "vulnerability-intelligence"\|"unavailable" }` |
| `GET /v1/exposures?applicationId=&status=&vulnerabilityId=` | `read` | | `Page<Exposure>` |
| `GET /v1/exposures/:id` | `read` | | `Exposure` |
| `POST /v1/exposures/:id/propose-mitigation` | `policies:write` | | `{ exposure: Exposure, class: MitigationClass, policy: Policy\|null (DRAFT), limitations: string[] }`. Curated knowledge first; with `ANTHROPIC_API_KEY` configured, an advisory outside the curated table gets an LLM-drafted shadow policy (`policy.source.generatedBy: "llm-proposal"`) or an evidence-backed refusal |
| `PATCH /v1/exposures/:id` | `incidents:write` | `{ status: "open"\|"mitigated"\|"accepted"\|"fixed" }` | `Exposure` |

Vulnerabilities are global (not tenant-scoped); exposures are tenant-scoped.

### Behavior, workflows, baselines

```ts
Baseline = { id, tenantId, applicationId, revision: number, status: "candidate"|"approved"|"superseded"|"rolled-back", eventCount, sessionCount, windowStart, windowEnd,
             excluded: { incidentSessions: number, quarantinedSessions: number, highRiskSessions: number, blockedEvents: number },
             profile: BehaviorProfile, createdAt, promotedAt: number|null, promotedBy: string|null }
SessionAnomaly = { sessionId, applicationId, userId: string|null, role: string|null, level: RiskLevel, score: number, signals: string[], eventCount: number, firstSeenAt, lastSeenAt }
```

| Route | Scope | Request | Response |
|---|---|---|---|
| `POST /v1/behavior/import` | `integrations:write` | `{ applicationId, format: "json"\|"ndjson"\|"csv"\|"otlp", data: string\|object }` or `multipart/form-data` with fields `applicationId`, `format`, file `file` | `201 { importId, accepted: number, rejected: number, quality: IngestionQualityReport }` |
| `GET /v1/behavior/quality?applicationId=` | `read` | | `{ applicationId, imports: { importId, at, format, accepted, rejected, quality }[], storedEvents: number, firstEventAt: number\|null, lastEventAt: number\|null }` |
| `GET /v1/behavior/sessions/anomalies?applicationId=&minLevel=` | `read` | | `Page<SessionAnomaly>` (default `minLevel=elevated`) |
| `GET /v1/workflows?applicationId=` | `read` | | `{ applicationId, generatedAt, eventCount, model: WorkflowModel\|null }` (`null` = engine unavailable or no events) |
| `GET /v1/baselines?applicationId=&status=` | `read` | | `Page<Baseline>` |
| `GET /v1/baselines/:id` | `read` | | `Baseline` |
| `POST /v1/baselines/build` | `policies:write` | `{ applicationId, windowDays?: number (default 30) }` | `201 Baseline` (always `candidate`; never active until promoted) |
| `POST /v1/baselines/:id/promote` | `approvals:write` | | `{ baseline: Baseline (approved), superseded: string\|null, bundleRevision }` |
| `POST /v1/baselines/:id/rollback` | `approvals:write` | | `{ baseline: Baseline\|null (the one approved now), rolledBack: string, bundleRevision }` |
| `POST /v1/baselines/compare` | `read` | `{ baseId, candidateId }` | `{ baseId, candidateId, report: unknown }` (`compareBaselines` output) |
| `POST /v1/baselines/:id/proposals` | `policies:write` | | `201 { policies: Policy[] }` (all DRAFT) |

Baseline builds exclude events from sessions linked to an incident, quarantined sessions, sessions that reached `high` risk, and requests that were blocked (SPEC §12).

### Policies

`Policy` as in `@fence/policy-schema`. Server-assigned: `id`, `revision`, `tenantId`, `status`, `mode`, `requiresApproval`, `createdAt`, `validation`.

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/policies?applicationId=&status=&category=` | `read` | | `Page<Policy & { external: ExternalState[] }>` |
| `GET /v1/policies/:id` | `read` | | `Policy & { external: ExternalState[] }` |
| `GET /v1/policies/:id/versions` | `read` | | `Page<{ revision, status, at, actor, policy: Policy }>` (one entry per stored change) |
| `POST /v1/policies` | `policies:write` | `{ applicationId, proposal: PolicyProposal, source?: Policy["source"], supersedes?: string, incidentId?: string }` | `201 Policy` (DRAFT, `mode` = `proposal.suggestedMode`) |
| `PATCH /v1/policies/:id` | `policies:write` | `{ proposal: PolicyProposal }` — only in DRAFT / VALIDATION_FAILED / REJECTED; bumps `revision`, status → DRAFT | `Policy` |
| `POST /v1/policies/:id/validate` | `policies:write` | | `{ policy: Policy (VALIDATED \| VALIDATION_FAILED), static: { ok, issues: ValidationIssue[], hook, requiredFields, edgeRepresentable }, conflicts: ValidationIssue[], backtest: BacktestReport\|null }` |
| `POST /v1/policies/:id/simulate` | `policies:write` | `{ windowDays?: number }` | `{ available: boolean, backtest: BacktestReport\|null, limitations: string[] }` (does not change status) |
| `POST /v1/policies/:id/submit` | `policies:write` | `{ note? }` | `{ policy: Policy, approval: Approval\|null }` — VALIDATED → PENDING_APPROVAL with an approval, or → APPROVED with `approval: null` when authority is `automatic` for the policy's action |
| `POST /v1/policies/:id/shadow` | `policies:write` | | `{ policy: Policy (SHADOW), bundleRevision }` — from APPROVED or ENFORCING |
| `POST /v1/policies/:id/enforce` | `policies:write` | | `{ policy: Policy (ENFORCING), bundleRevision }` — from APPROVED or SHADOW; needs a decided approval bound to the current revision + action hash, else 403 `authority_forbidden` |
| `POST /v1/policies/:id/revoke` | `policies:write` | `{ reason? }` | `{ policy: Policy (REVOKED), bundleRevision: number\|null, external: ExternalState[] }` |
| `POST /v1/policies/:id/rollback` | `policies:write` | `{ reason? }` | `{ policy: Policy, bundleRevision }` — ENFORCING → SHADOW; SHADOW → REVOKED |
| `POST /v1/policies/:id/external/reconcile` | `policies:write` | | `{ policy: Policy, external: ExternalState[] }` — asks each connected firewall what is actually deployed and records it (`active` / `drifted` / `absent` / `unknown`), retries a `failed` deployment or rollback, and deploys to a firewall connected after the policy started enforcing |
| `POST /v1/policies/exceptions/translate` | `policies:write` | `{ applicationId, text }` | `{ provider: string, proposal: PolicyProposal\|null, policy: Policy\|null (DRAFT), limitations: string[] }` |

Illegal status change → 409 `illegal_transition`. `supersedes`: when the new policy reaches SHADOW/ENFORCING the named policy moves to SUPERSEDED in the same bundle revision. Action hash = `sha256(canonicalJson({ policyId, revision, bundled: <BundledPolicy projection without mode> }))`, hex. `supersedes` and `incidentId` on `POST /v1/policies` must name a policy / incident of the same `applicationId`, else 404. The `shadow`, `enforce`, `revoke` and `rollback` responses also carry `external: ExternalState[]`.

#### External firewall enforcement (Vercel Firewall, Cloudflare custom rules)

Fence sits on top of the firewall the customer already has: when a policy is ENFORCING and a firewall is connected for its application (see Integrations), the control plane creates the equivalent rule there through the provider's API, and removes it when the policy stops enforcing (revoked, rolled back to shadow, superseded, quarantine restored). The agent bundle is cut and committed first; the provider is called afterwards, so a provider failure never blocks or fails the local path — it is recorded and shown.

```ts
ExternalState = { provider: "vercel"|"cloudflare", status: ExternalStatus, resourceId: string|null /* the provider's rule id */, revision: number /* policy revision */, at: number,
                  reasons?: string[], approvalId?: string }
ExternalStatus = "active" | "pending"                    // deployed and confirmed / accepted, not confirmed yet
               | "unsupported" | "invalid"               // not representable at the edge; reasons say why; nothing was deployed
               | "pending-approval" | "approved" | "rejected" | "forbidden"   // authority for apply-external-waf-policies
               | "failed"                                // the provider refused or was unreachable; retry with /external/reconcile
               | "cancelled"                             // the policy stopped enforcing before anything was deployed
               | "rolled-back" | "rollback-failed"       // rule removed / removal failed (a rule may still exist; retry with /external/reconcile)
               | "drifted" | "absent" | "unknown"        // set by /external/reconcile: rule changed outside Fence / missing / provider unreachable
```

- **Exact or nothing.** Each enforcer's `validatePolicy` decides. What a provider can express is whatever its enforcer accepts (see `capabilities` on `GET /v1/integrations`): an enforced `deny` / `quarantine` without expiry, scoped by what the edge can see of a request. Anything that needs application context (roles, sessions, operations, body keys), other actions (rate limits, step-up) or shadow mode is recorded as `unsupported` with `reasons[0] = "not representable at the edge"`; it is never weakened or approximated. SHADOW policies are never sent.
- **Authority.** Deploying runs `authorize()` for `apply-external-waf-policies` (default `ask-first`). `needs-approval` → one `Approval` of `kind: "external-deployment"` is created (`resourceType: "policy"`, `actionHash = "external:" + <policy action hash>`), the state is `pending-approval` with its `approvalId`, and approving it through `POST /v1/approvals/:id/approve` deploys. `forbidden` → `forbidden`. A local activation approval can never be used for the edge, nor the other way round.
- **Audit and events.** Audit actions `external.deploy`, `external.rollback`, `external.unsupported`, `external.request-approval`, `external.approve`, `external.reject`, `external.cancel`, `external.reconcile` (resource = the policy; detail `{ provider, status, revision, resourceId, reasons }`; outcome `failed` on provider errors). Every state change also emits the `policy.external` stream event.
- **Latency.** The request waits up to `FENCE_EXTERNAL_SYNC_WAIT_MS` (default 8000) for the provider so the response can show the outcome; a slower provider finishes in the background and reports through the event stream.
- **Not covered.** `POST /v1/applications/:id/pause` does not remove edge rules; disconnecting an integration does not remove rules already deployed (they become `rollback-failed` when their policy stops enforcing). Runs are serialized per application inside one control-plane process only.

### Policy bundles — `read`

```ts
BundleSummary = { applicationId, revision, issuedAt, expiresAt, keyId, alg, policyCount, policyIds: string[], protectionPaused: boolean, baselineId: string|null, reason: string,
                  distribution: { state: DistributionState, liveAgents: number, distributed: number, received: number, active: number, verified: number, rejected: number } }
AgentDistribution = { agentId, instanceId, agentStatus: "live"|"stale"|"offline", status: "distributed"|"received"|"active"|"enforcement-verified"|"rejected"|"pending", reason: string|null, at: number|null }
```

`distribution.state`: `approved` (cut, no agent fetched it), `distributed`, `received`, `active`, `enforcement-verified` (all live agents at that level), `propagation-incomplete` (some live agents reached `active`, others lag or rejected).

| Route | Response |
|---|---|
| `GET /v1/policy-bundles?applicationId=` (required) | `Page<BundleSummary>` |
| `GET /v1/policy-bundles/:revision?applicationId=` | `BundleSummary & { agents: AgentDistribution[], signed: SignedBundle }` |
| `GET /v1/policy-bundles/keys` | `{ keys: { keyId, alg, publicKeyPem, status: "active"\|"next"\|"retired", createdAt }[] }` |
| `POST /v1/policy-bundles/keys/rotate` (`authority:write` + platform operator) | `{ published: keyId, activated: keyId\|null }` — first call publishes a `next` key in `trustedKeys`; second call activates it and retires the old one |

### Approvals

```ts
Approval = { id, tenantId, applicationId, kind: "policy-activation"|"quarantine"|"restoration"|"external-deployment",
             action: AuthorityAction, resourceType: "policy"|"quarantine", resourceId: string,
             policyId: string|null, policyRevision: number|null, actionHash: string, summary: string,
             status: "pending"|"approved"|"rejected"|"expired", requestedBy: string, decidedBy: string|null, decidedAt: number|null, comment: string|null,
             expiresAt: number, createdAt: number }
```

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/approvals?applicationId=&status=` | `read` | | `Page<Approval>` |
| `GET /v1/approvals/:id` | `read` | | `Approval` |
| `POST /v1/approvals/:id/approve` | `approvals:write` | `{ actionHash: string, comment? }` | `{ approval: Approval, policy?: Policy, quarantine?: Quarantine }` — performs the bound action |
| `POST /v1/approvals/:id/reject` | `approvals:write` | `{ reason? }` | `{ approval: Approval, policy?: Policy, quarantine?: Quarantine }` |

Single use: a second decision → 409 `approval_already_decided`. `actionHash` must equal the approval's hash **and** the resource's current hash (policy edited after the request → 409 `approval_binding_mismatch`). Expired → 409 `approval_expired`.

### Incidents

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/incidents?applicationId=&state=&severity=` | `read` | | `Page<Incident>` |
| `POST /v1/incidents` | `incidents:write` | `{ applicationId, title, severity: Severity, potentialImpact?, affectedEndpoints?: {method,route}[], affectedSessions?: string[], vulnerabilityId? }` | `201 Incident` (`detectionSource: "manual"`) |
| `GET /v1/incidents/:id` | `read` | | `Incident` |
| `GET /v1/incidents/:id/timeline` | `read` | | `Page<IncidentTimelineEntry>` (oldest first) |
| `POST /v1/incidents/:id/transition` | `incidents:write` | `{ to: IncidentState, note? }` | `Incident` (409 `illegal_transition` per `INCIDENT_TRANSITIONS`) |
| `POST /v1/incidents/:id/notes` | `incidents:write` | `{ summary, data? }` | `201 IncidentTimelineEntry` |
| `POST /v1/incidents/:id/assign` | `incidents:write` | `{ owner: string\|null }` | `Incident` |
| `POST /v1/incidents/:id/contain` | `quarantines:write` | `{ scope?: PolicyScope (default: the incident's affected endpoints), reason?, reviewInHours?, operationalImpact? }` | same as `POST /v1/quarantines` |
| `GET /v1/incidents/:id/remediation` | `read` | | `RemediationContext` |

```ts
RemediationContext = { incident: Incident, vulnerability: Vulnerability|null, exposures: Exposure[], quarantines: Quarantine[], activePolicies: Policy[],
                       dependencyUpgrades: { package, installedVersion, fixedVersion: string|null }[], affectedEndpoints: {method,route}[],
                       recommendations: string[], verificationRequirements: string[], restorationChecklist: RestorationChecklist|null, uncertainties: string[], generatedAt: number }
```

Detection: an enforced blocking `EnforcementRecord` (`deny`/`quarantine`/`restrict-session`/`require-step-up-auth`/`rate-limit`, `mode: enforce`, `enforced: true`, category ≠ `endpoint-quarantine`) or a session at `riskLevel: high` raises an incident, folded by `dedupKey` (`runtime-policy:<app>:<policyId>` / `behavioral:<app>:<sessionId>`) into one open incident (`signalCount` grows, timeline gets a `signal` entry at most once per minute).

### Quarantines

`Quarantine` as in shared-types. Responses add `reviewOverdue: boolean` (a passed `reviewAt` only flags; it never restores) `distribution: BundleSummary["distribution"] | null`, `external: ExternalState[]` (the quarantine policy's rules at the customer's firewall) and `containment: "none"|"unconfirmed"|"agents"|"edge-only"|"agents-and-edge"`.

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/quarantines?applicationId=&state=&incidentId=` | `read` | | `Page<QuarantineView>` |
| `GET /v1/quarantines/:id` | `read` | | `QuarantineView` |
| `POST /v1/quarantines` | `quarantines:write` | `{ applicationId, incidentId?, scope: PolicyScope (needs ≥1 of routes/operations), reason, operationalImpact?, reviewInHours? (default 24), owner?, severity?, confidence? }` | authority `allowed` → `201 { status: "quarantining", quarantine: QuarantineView (QUARANTINING), policy: Policy, approval: null, bundleRevision }`; `needs-approval` → `202 { status: "pending-approval", quarantine (THREAT_IDENTIFIED), policy (PENDING_APPROVAL), approval: Approval, bundleRevision: null }`; `forbidden` → 403 |
| `PATCH /v1/quarantines/:id/checklist` | `incidents:write` | any of `{ fixImplemented, securityTestsPass, regressionTestsPass, fixedVersionDeployed, vulnerableInstancesDrained }` (booleans) + `evidence?: string` | `QuarantineView` |
| `POST /v1/quarantines/:id/request-restoration` | `restoration:request` | `{ note? }` | `202 { status: "pending-approval", quarantine: QuarantineView, approval: Approval, missing: string[] }` (approving it sets `restorationAuthorized`) |
| `POST /v1/quarantines/:id/restore` | `quarantines:write` | | `{ quarantine: QuarantineView (RESTORED), policy: Policy (REVOKED), bundleRevision }`; 409 `checklist_incomplete` unless all six items are true; 403 `authority_forbidden` if `restore-endpoints` is `never` |

State follows agent acks of the bundle revision carrying the quarantine policy: all live agents `active` → `QUARANTINED`; some → `PARTIALLY_QUARANTINED`; all rejected → `QUARANTINE_FAILED`. With zero live agents it stays `QUARANTINING` — unless the quarantine policy has an `active` external deployment: then it becomes `QUARANTINED` with `containment: "edge-only"` (audit `quarantine.edge-contained`; the incident moves to CONTAINED), because the rule at the customer's firewall blocks the scope before it reaches the origin. `containment` is computed on every read: `agents` = at least one live agent has the bundle active, `edge-only` = only a confirmed edge rule, `unconfirmed` = neither yet, `none` = not in a containing state. Restoring removes the edge rule (`external[].status: "rolled-back"`). Omitted `incidentId` creates a manual incident. The quarantine policy is `category: "endpoint-quarantine"`, `action: quarantine`, `mode: enforce`, `priority: 1000`.

### Verifications

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/verifications?applicationId=&incidentId=` | `read` | | `Page<VerificationJob>` |
| `POST /v1/verifications` | `verification:request` | `{ applicationId, kind, incidentId?, target: VerificationJob["target"] }` | `201 VerificationJob` (`queued`) |
| `GET /v1/verifications/:id` | `read` | | `VerificationJob` |
| `POST /v1/verifications/:id/result` | `verification:report` (never effective on MCP tokens) | `{ status: "running"\|"completed"\|"failed"\|"timed-out", result?, securityTestsPass?, regressionTestsPass?, evidence?, limitations? }` | `VerificationJob` — a completed job linked to an incident copies the two test flags into that incident's quarantine checklists |

### Integrations

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/integrations` | `read` | | `{ slack: { connected, mode: "local-outbox"\|"web-api", channel: string\|null }, github: { connected }, cloudflare: ExternalIntegration, vercel: ExternalIntegration }` |
| `POST /v1/integrations/:provider/connect` (`slack`\|`github`\|`cloudflare`\|`vercel`) | `integrations:write` | `{ config: Record<string,string> }` (slack: `botToken`, `signingSecret`, `channel`; vercel: `token`, `projectId`, `teamId?`, `applicationId?`; cloudflare: `token`, `zoneId`, `applicationId?` — validated, unknown keys → 400, and the stored set is replaced, not merged) | `{ provider, connected: true }` |
| `DELETE /v1/integrations/:provider` | `integrations:write` | | `204` |
| `GET /v1/integrations/:provider/status` | `read` | | `{ provider, connected, mode?, detail? }`; for `vercel` / `cloudflare`: `{ provider } & ExternalIntegration` |
| `GET /v1/integrations/slack/local-outbox?limit=` | `read` | | `{ items: { id, at, channel, text, blocks: unknown[], incidentId: string\|null, approvalId: string\|null }[] }` newest first |

```ts
ExternalIntegration = { connected: boolean, applicationId?: string|null /* application the firewall is bound to; null = every application of the tenant */,
                        capabilities?: { fields: string[], actions: string[], limitations: string[], permissions: string[], ruleLimit: number|null, propagation: "immediate"|"eventual"|"unknown", rollback: boolean },
                        error?: string }
```

`capabilities` is asked from the provider on every call (`permissions` lists what the token was actually seen to be allowed to do); `error` replaces it when the provider cannot be reached. Credentials are stored like the Slack ones (the `integrations.config` column), are never returned by any route and never written to the audit log (only the key names are). The local outbox is tenant-wide, so tokens with an application allow-list (MCP) get 403 `forbidden` on it.

### Log drains (Vercel) — traffic by origin → rule proposals

A drain delivers the customer's request logs; a deterministic detector (`@fence/log-drain`) keeps a baseline per origin (country, `/24` or `/48` network, user-agent family) and reports the origins that deviate from it when a 5-minute window closes. Each reported origin becomes one **DRAFT** policy through the ordinary proposal pipeline; nothing is enforced or sent to a firewall until a person walks it through validate → submit → approve → enforce.

```ts
LogDrain = { id, applicationId, provider: "vercel", label, ingestUrl, createdAt, lastReceivedAt: number|null,
             counters: { batches, entriesReceived, entriesAccepted, entriesSkipped, findings },
             baseline: { windowsLearned, windowsRequired /* no finding before this many */, openWindowStart: number|null },
             detector: { windowSeconds /* 300 unless set at registration */, proposeKinds: ("country"|"cidr"|"user-agent")[] } }
IngestSummary = { drainId, format: "ndjson"|"json-array", received, accepted, skipped, late /* older than the previous window, dropped */, findings,
                  suppressed /* findings for an origin kind this drain does not propose */,
                  proposals: { proposalId, policyId, kind, value, deduplicated: boolean, occurrences }[],
                  funnel: FunnelBatch,
                  alarms: { fired: { firingId, alarm, key }[], suppressed /* folded into a firing inside the cooldown */,
                            dropped /* over FENCE_ALARM_MAX_FIRINGS_PER_BATCH */, inactive: { alarm, why }[],
                            buffered: boolean /* false: Redis unavailable, the triggers saw this batch only */ } | null }
DrainProposal = { id, applicationId, drainId, kind: "country"|"cidr"|"user-agent", value, policyId, rules: string[] /* detector rules that fired */,
                  suggestedAction: "deny"|"challenge"|"log", requiresReview: boolean, rationale,
                  evidence: { windowStart, windowEnd, sampleCount, observed: { requests, total, share, errorRatio, sensitiveRatio },
                              baseline: { requests, total, share, errorRatio, sensitiveRatio, windows, overallErrorRatio, overallSensitiveRatio } },
                  occurrences /* windows in which the origin was reported */, lastWindowStart, firstSeenAt, lastSeenAt,
                  policy: { id, title, status, mode, revision, action, scope, conditions, explanation }, external: ExternalState[] }
```

| Route | Scope | Request | Response |
|---|---|---|---|
| `POST /v1/integrations/vercel/log-drains` | `integrations:write` | `{ applicationId, label?, secret? (16–256 chars: the secret Vercel already holds; omitted = one is generated), detector?: { windowSeconds? (integer 10–3600, default 300), proposeKinds? (non-empty subset of "country", "cidr", "user-agent"; default all) } }` | `201 { drain: LogDrain, ingestUrl, secret, signatureHeader: "x-vercel-signature" }` — the only response that ever carries the secret |
| `GET /v1/integrations/vercel/log-drains?applicationId=` | `read` | | `{ items: LogDrain[] }` (newest first, max 200) |
| `DELETE /v1/integrations/vercel/log-drains/:id` | `integrations:write` | | `204`; the secret and the learned baseline are erased, deliveries answer 404 |
| `GET /v1/integrations/vercel/log-drains/proposals?applicationId=&limit=` | `read` | | `{ items: DrainProposal[] }` (most recently seen first) |

**Ingest** (`POST /v1/integrations/vercel/log-drain/:drainId`, listed under Unauthenticated): 404 unknown or deleted drain · 403 `forbidden` "invalid drain signature" for a missing, malformed or wrong signature alike · 413 body over `FENCE_LOG_DRAIN_MAX_BODY_BYTES` (default 4 MiB) · 429 + `Retry-After` over `FENCE_LOG_DRAIN_MAX_BATCHES_PER_MINUTE` (default 600, counted per drain after the signature is verified, per process) · 400 a body that starts with `[` and is not a JSON array · 202 otherwise. At most 20 000 records per batch are read; records without `proxy` (build output) or without `proxy.clientIp` are counted in `skipped`. Batches of one drain are serialized with a row lock and the detector state is stored with each batch.

**Finding → policy.** `country` → `request.country in [value]`; `cidr` → `request.ip in-cidr [value]`; `user-agent` → `request.userAgent contains value`. Category `application`, action always `deny` (there is no challenge action), `source = { kind: "behavioral-learning", generatedBy: "deterministic", ref: "log-drain:<drainId>" }`, the evidence line and the detector's rationale are copied into the policy, and `scope.routes` is `<prefix>*` for each sensitive prefix when the proposal came from the sensitive-path rule. When several detector rules fire for one origin in one window, the one with the strongest suggestion decides scope and wording. `suggestedAction: "challenge"` or `"log"` sets `requiresReview: true` and says so in the policy's explanation; `"log"` also proposes `mode: "shadow"`. `confidence` is an ordinal restatement of the suggestion (deny 0.8, challenge 0.6, log 0.3), not a measured probability. The candidate passes `validatePolicyStatic` before it is stored; a finding the policy language cannot express (requests without a user agent) is dropped and counted in the batch event.

**Per-drain detector settings.** `detector.windowSeconds` changes the window length for that drain only; every threshold stays the `@fence/log-drain` default. `detector.proposeKinds` limits which origin kinds become proposals: findings of the other kinds are still detected (and kept out of the baseline) but are only counted in `suppressed`. Use `["user-agent"]` when the traffic a drain carries shares one origin address, so that a network or country rule could only describe the sender. Settings are fixed at registration (delete and register again to change them).

**Deduplication.** One `DrainProposal` per `(application, kind, value)`. While its policy is in any status other than `REVOKED` / `SUPERSEDED`, a new finding for that origin only updates `evidence`, `rules`, `occurrences` and `lastSeenAt`; the policy is not touched. After that a new DRAFT is created and the row points at it.

**Country.** Vercel's drain carries no client country. It is resolved from a local range table (`FENCE_GEO_RANGES` inline JSON or `FENCE_GEO_RANGES_FILE`, an array of `{ cidr, country?, asn? }`) — a local adapter, not a geolocation database. Without a table there are no country findings, only network and user-agent ones.

**Quiet drains.** A window is evaluated when a later entry arrives. The worker job `log-drain-window-close` (every minute) closes the window of a drain whose window is over and that received nothing for `FENCE_LOG_DRAIN_IDLE_CLOSE_MS` (default 120 000).

**Limitations.** The drain secret is stored as given, like the other integration credentials (`integrations.config`): verifying the HMAC needs the raw value. There is no secret rotation (delete and register again). Revoking a DRAFT proposal does not silence its origin: if the anomaly persists it is proposed again.

### Log funnel — `read`

Every batch a log source delivers is also classified by `@fence/traffic-funnel` (floor 1 signatures and bans, floor 2 application profile, floor 3 review). The funnel counts; it blocks nothing and creates no policy. Its state is stored with the detector's, under the same lock. The profile is the code manifest in force for the application when there is one (`complete`, or `partial` when the scan was truncated), otherwise the profile learned from the same logs (`partial`).

| Route | Response |
|---|---|
| `GET /v1/integrations/vercel/log-drains/:id/funnel?limit=` | `FunnelView` (`limit` 1–50, default 20: review samples) |
| `GET /v1/integrations/datadog/log-sources/:id/funnel?limit=` | same |

```ts
FunnelSummary = { total, stage1: { blocked, byRule }, stage2: { allowed, flagged, byReason }, stage3: { review, byReason }, reviewRate }
FunnelView = { drainId, applicationId, provider, readable /* false: the stored state could not be read and counters restart */,
               cumulative: FunnelSummary,
               recent: FunnelSummary & { windowSeconds, windows, from, to },
               windows: (FunnelSummary & { start, end })[],
               profile: { source: "code", coverage, endpoints, commit, repository } | { source: "learned", coverage: "partial", endpoints, observed } | null,
               inactive: { stage, rule, why }[]   // what cannot trigger with this source or profile; a zero there is not "nothing happened"
               alarms: { inactive: { alarm: "A1".."A7", why }[] }   // alarms this source/profile cannot evaluate (see Alarms)
               review: { at, method, path, status, network /* /24 or /48 */, reason, detail }[] }
```

### Alarms — `read`

Deterministic triggers (`@fence/alarms`, no LLM) over every batch a log drain or log source delivers, evaluated after the funnel, outside the ingest transaction. Each batch is appended to a raw buffer per application in Redis (`fence:alarm-buffer:<tenant>:<app>`, capped at `FENCE_ALARM_BUFFER_MAX_ENTRIES` = 5000 entries, expiring `FENCE_ALARM_BUFFER_TTL_MS` = 5 min after the last batch, entries older than that by event time ignored); raw addresses and query strings exist only there. Only entries of the new batch can trigger; older buffered entries are context. Every span and window is anchored on the entries' timestamps, not on the clock, so a late batch is judged as if it had arrived on time.

| Alarm | Key | Fires when (defaults) | Agent goal |
|---|---|---|---|
| A1 rate-limit block | network (`/24`, IPv6 `/48`: the detector's prefixes) | ≥ 3 entries with `wafAction = "rate_limit"` within 60 s. A bare 429 never counts. | content-based rule (path / query / user agent / method), not an IP ban |
| A2 signature reached app | network + route | a stage-1 signature match (also re-checked for `ip-banned` entries) answered 2xx or 5xx and not stopped by the firewall. Severity `critical`; also opens or folds into an incident (`detectionSource: "runtime-policy"`, severity `high`, dedup `alarm:A2:<app>:<key>`) | block the payload on the route |
| A3 credential stuffing | route | ≥ 20 answers 401/403 on an auth-like route (a segment `login`, `signin`, `auth`, `session`, `token`, `oauth`, `password`, `otp`, `mfa`, …) within 120 s, from ≥ 8 addresses, the busiest ≤ 25 % | step-up on the route keyed on user agent or ASN |
| A4 scanning | network | ≥ 20 answers 404/405 or funnel `unknown-endpoint`/`unexpected-method` to ≥ 10 distinct paths within 60 s | path-pattern or scanner user-agent rule, not an IP ban |
| A5 route 5xx spike | route | ≥ 10 5xx within 120 s, rate ≥ max(3 × baseline, baseline + 10 pts), ≥ 1 stage-3 review request on the route in the same span. Baseline = the funnel's closed 5-minute windows (per-route tallies): ≥ 3 windows and ≥ 100 requests on the route, otherwise reported inactive instead of firing | endpoint quarantine or payload rule |
| A6 evasion after block | network | after a blocked request (`wafAction` deny/challenge, or 403/406 on a signature match), ≥ 3 distinct spellings (case, percent-encoding, method) of the same canonical request within 120 s | hardened revision of the covering active policy (`supersedes` it), else one rule naming every spelling |
| A7 review-rate spike | app | ≥ 10 review requests and ≥ 50 requests within 5 min, rate ≥ max(3 × baseline, baseline + 5 pts); baseline ≥ 3 closed funnel windows and ≥ 300 requests, otherwise inactive | investigate; no candidate is a valid answer |

**Inactive.** A1 needs Vercel's `proxy.wafAction` (only Vercel drains carry it; Datadog and origin sources report A1 inactive). A6 is partial without it. A5 and A7 need stage-3 review, which logs can only produce as `rare-route` on a learned or partial profile; with a complete code manifest they are inactive. Returned in `IngestSummary.alarms.inactive` and `FunnelView.alarms.inactive`.

**Window** (what is stored and shown to the agent): the key's entries from `max(10 s, time since the key's first entry in the last 2 min)` before the triggering entry up to it, newest 100 kept (`truncated` counts the rest). Entries are redacted before they are stored: the address becomes its network, query values become `[redacted:<length>]` except a value that itself matched a stage-1 signature (the payload), and JWTs, e-mails, long digit runs and opaque tokens are masked everywhere.

**Cooldown and budget.** A firing for the same `(application, alarm, key)` within `FENCE_ALARM_COOLDOWN_MS` (15 min) only increments `suppressed` on the first one (serialized with an advisory lock). At most `FENCE_ALARM_MAX_FIRINGS_PER_BATCH` (20) firings per batch, most severe first. Model calls per tenant: `FENCE_ALARM_LLM_CALLS_PER_HOUR` (20) and `FENCE_ALARM_LLM_TOKENS_PER_DAY` (500 000), each call reserved at `FENCE_ALARM_LLM_TOKENS_PER_CALL` (60 000) before it is made.

**Agent.** The worker job `alarm-agent` (5 s tick) takes pending firings; nothing runs in the drain request. Each firing carries deterministic candidate policies built from its window and already passed through `PolicyProposalSchema` and `validatePolicyStatic`; the model (role `reviewAlarm` of `@fence/ai`, fenced untrusted data, zod-validated output) can only pick one by index or none — it never writes a condition. The pick is re-validated and created as a **DRAFT** (`source.generatedBy = "llm-proposal"`, `ref = "alarm:<id>"`, mode `shadow`, `incidentId` for A2, `supersedes` for an A6 hardening). With `FENCE_ALARM_AUTO_SHADOW=true` the draft is validated and submitted, and moves to SHADOW only when `authorize` allows the action outright; it never reaches ENFORCING. No `ANTHROPIC_API_KEY` ⇒ `ai-unavailable`: the firing is stored and listed, with no proposal. Model: `FENCE_ALARM_MODEL` (default `claude-opus-5-5`).

```ts
AlarmFiring = { id, applicationId, drainId, alarm: "A1".."A7", name, key, keyKind: "network"|"network+route"|"route"|"app",
                severity: "low"|"medium"|"high"|"critical", triggerAt /* event time */, reason, goal, metrics: Record<string, number|string>,
                window: { from, to, size, truncated, entries?: RedactedEntry[] /* GET /:id only */ },
                candidates: { index, title, category, action, basis, supersedes: string|null, proposal?: PolicyProposal /* GET /:id only */ }[],
                suppressed, lastSuppressedAt: number|null, incidentId: string|null,
                agent: { status: "pending"|"running"|"proposed"|"no-action"|"ai-unavailable"|"budget-exceeded"|"failed", attempts, calledModel, tokens,
                         result: { summary, evidence, confidence, limitations, requiredVerification, provenance, candidates, chosen: number|null, autoShadow? } | { reason } | { error } | null },
                policyId: string|null, createdAt, updatedAt }
RedactedEntry = { at, network, country?, asn?, method, path, query?, status, userAgent?, wafAction?, wafRuleId?, funnel?: { stage, verdict, reason, ruleId? } }
```

| Route | Response |
|---|---|
| `GET /v1/alarms?applicationId=&alarm=&status=&limit=&cursor=` | `Page<AlarmFiring>` newest first (`status` = agent status); 404 for an application that is not visible |
| `GET /v1/alarms/:id` | `AlarmFiring` with window entries and candidate proposals; 404 for another tenant's firing |

Events on the stream: `alarm.fired` `{ firingId, alarm, name, key, severity, reason, triggerAt, incidentId }`, `alarm.agent` `{ firingId, alarm, status, policyId }`. Firings are deleted after `FENCE_RETENTION_EVENTS_DAYS`.

### Log sources (Datadog) — pulled logs → the same detector and funnel

| Route | Scope | Body | Response |
|---|---|---|---|
| `POST /v1/integrations/datadog/log-sources` | `integrations:write` | `{ applicationId, label?, site (closed list of Datadog sites), apiKey, applicationKey, query, indexes?, lookbackMinutes? (0–1440, default 15), pullIntervalSeconds? (15–3600), detector? }` | `201 { source: LogSource, probe: { status: "ok" \| "unverified", detail } }`. One event is searched before storing: 400/401/403 from Datadog → `400 validation_failed`; a network error or 5xx registers the source with `probe.status: "unverified"` |
| `GET /v1/integrations/datadog/log-sources?applicationId=` | `read` | | `{ items: LogSource[] }` |
| `DELETE /v1/integrations/datadog/log-sources/:id` | `integrations:write` | | `204`; credentials, cursor, baseline and funnel state are erased |

```ts
LogSource = LogDrain without ingestUrl & { mode: "pull", datadog: { site, query, indexes } | null,
            pull: { status: "never-run" | "ok" | "error" | "rate-limited", intervalSeconds, cursor, nextPullAt, lastPullAt, consecutiveFailures,
                    lastError: { code, status?, detail, at } | null,
                    lastRun: { from, to, events, accepted, duplicates, lateWithoutId, truncated } | null } }
```

The worker job `log-source-pull` (a 15 s tick; each source has its own `nextPullAt`) searches `[cursor − FENCE_LOG_SOURCE_OVERLAP_MS, now − FENCE_LOG_SOURCE_INDEXING_MARGIN_MS]`, drops events already seen in the overlap by id, takes at most `FENCE_LOG_SOURCE_MAX_EVENTS` per run (the cursor then stops at the last event received) and feeds the entries to the same detector and funnel as a drain; proposals appear in `GET /v1/integrations/vercel/log-drains/proposals`. On 429 or 5xx the cursor does not move and the next pull is delayed (the provider's reset time, or exponential backoff up to `FENCE_LOG_SOURCE_MAX_BACKOFF_MS`); the error is in `pull.lastError`.

**Credentials.** `apiKey` and `applicationKey` are stored unencrypted in `log_drains.credentials`, like the Vercel token today (known limitation). No route returns them, and they are not written to logs, audit entries or events.

### Code inventory — endpoints declared in the repository → method rules

`POST /v1/applications/:id/code-inventory` is listed under Agent-facing. The manifest is untrusted CI input: it is validated, stored as data, and nothing in it is executed or interpolated into SQL or policy expressions.

| Route | Scope | Response |
|---|---|---|
| `GET /v1/applications/:id/code-inventory` | `read` | `{ applicationId, current: { publishId, commit, ref, repository, generatedAt, receivedAt, manifest } \| null, lastPublish, history }` (the last 20 publishes; each with `applied`, `endpoints`, `unresolved`, `diff: { counts, added, removed, changed }` computed by the server against the manifest it replaced, lists capped at 100) |
| `GET /v1/applications/:id/code-inventory/proposals?limit=` | `read` | `{ items: CodeProposal[] }` |

```ts
CodeProposal = { id, applicationId, kind: "method-allowlist" | "content-type-allowlist" | "require-credentials" | "unlisted-route", route, variant,
                 deployable /* a policy exists */, policyId, policy: PolicyBrief | null,
                 reason /* why there is no policy, or why it was deferred */,
                 edge: { vercel, cloudflare, reasons } | null   // whether each firewall can express the rule
                 deniedMethods, rule /* the scanner's rule: methods, confidence, suggestedAction, rationale, source */,
                 stale, staleSince, staleReason, revisionPolicyId, revisionPolicy: PolicyBrief | null,
                 commit, firstSeenAt, lastSeenAt, external: ExternalState[] }
```

- **A manifest older than the one in force** (`generatedAt`) is recorded with `applied: false` and changes nothing.
- **`method-allowlist`** becomes a DRAFT policy through the ordinary pipeline (`validatePolicyStatic` included): `action: deny`, `scope.routes: [route]`, `scope.methods` = GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS minus the declared ones (HEAD is declared wherever GET is, OPTIONS always). `source: { kind: "system", generatedBy: "deterministic", ref: "code-inventory:<commit>" }`. One proposal per (application, kind, route): publishing again revises the open draft or leaves it alone.
- **No block** for rules with low confidence, rules the scanner suggested only logging for, or a truncated scan: they are stored as recommendations with `reason`, and an open draft for that route is revoked.
- **`content-type-allowlist`, `require-credentials`, `unlisted-route`** are always recommendations: the firewall translators have no content-type condition, the policy language refuses conditions on `authorization` and `cookie`, and a scope cannot say "every route except".
- **An approved or enforcing policy the code no longer agrees with is not modified.** The proposal gets `stale: true` with `staleReason`, and `revisionPolicyId` points to a replacement DRAFT that supersedes it when enforced. A route that left the code is flagged the same way, without a replacement.
- At most `FENCE_CODE_INVENTORY_MAX_DRAFTS` (200) drafts are created per publish; the rest are stored with `reason` and drafted by a later publish.
- Audit `code-inventory.publish`; event `code-inventory.received`.

### Authority

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/authority?applicationId=` | `read` | | `AuthorityMatrix` |
| `PUT /v1/authority` | `authority:write` | `{ applicationId, matrix: Partial<Record<AuthorityAction, { mode: AuthorityMode, limits?: AuthorityGrant["limits"], expiresAt?: number\|null }>> }` | `AuthorityMatrix` |
| `GET /v1/authority/grants?applicationId=` | `read` | | `Page<AuthorityGrant>` |
| `POST /v1/authority/grants/:id/revoke` | `authority:write` | | `AuthorityGrant` |
| `POST /v1/authority/check` | `read` | `{ applicationId, action: AuthorityAction, context?: AuthorityContext }` | `{ decision: "allowed"\|"needs-approval"\|"forbidden", reason: string, mode: AuthorityMode, limits }` (dry run) |

```ts
AuthorityMatrix = { applicationId, matrix: Record<AuthorityAction, { mode: AuthorityMode, limits: AuthorityGrant["limits"], grantId: string|null, source: "default"|"grant", expiresAt: number|null }> }
AuthorityContext = { severity?: Severity, confidence?: number, endpoints?: number, sessions?: number, durationSeconds?: number }
```

`authorize()` is deterministic: no live grant → `DEFAULT_AUTHORITY`; `never` → forbidden; `ask-first` → needs-approval; `automatic` → allowed only if severity ≥ `minSeverity`, confidence ≥ `minConfidence`, endpoints ≤ `maxEndpoints`, sessions ≤ `maxSessions`, duration ≤ `maxDurationSeconds` and fewer than `maxActionsPerHour` automatic uses in the last hour — otherwise it degrades to needs-approval. Every call is written to the audit log.

### Audit — `read`

`GET /v1/audit?applicationId=&action=&resourceType=&resourceId=&actorId=&since=` → `Page<AuditEvent>`.

### Event stream — `read`

`GET /v1/events/stream?applicationId=` — `text/event-stream`. Auth by the `Authorization` header only (a token in the query string is rejected with 401). Each message: `id: <id>`, `event: <type>`, `data: SecurityEvent`. Comment `: ping` every 15 s. `Last-Event-ID` is not replayed.

```ts
SecurityEvent = { id: string, type: SecurityEventType, tenantId: string, applicationId: string|null, at: number, data: Record<string, unknown> }
SecurityEventType = "enforcement"        // data: EnforcementRecord & { agentId }
                  | "incident.created" | "incident.updated"      // data: { incident: Incident }
                  | "quarantine.updated"                         // data: { quarantine: Quarantine }
                  | "policy.updated"                             // data: { policyId, status, revision, category, title }
                  | "policy.external"                            // data: { policyId, provider, status: ExternalStatus, revision, resourceId, reasons }
                  | "bundle.published"                           // data: { revision, policyCount, protectionPaused, reason }
                  | "bundle.ack"                                 // data: { revision, agentId, status }
                  | "approval.created" | "approval.decided"      // data: { approval: Approval }
                  | "agent.registered"                           // data: { agentId, instanceId }
                  | "log-drain.batch"                            // data: { drainId, provider, funnel: { summary: FunnelSummary, profile }, format, received, accepted, skipped, skippedByReason, late, findings, suppressed, unrepresentable, openWindowStart,
                                                                 //         sample: { at, method, path, status, network /* /24 or /48, never the address */, country, userAgent /* family */ }[] (last 20 lines), sampleOmitted }
                  | "log-drain.finding"                          // data: { drainId, proposalId, policyId, kind, value, rules, suggestedAction, requiresReview, deduplicated, occurrences, rationale, evidence }
                  | "code-inventory.received"                    // data: { publishId, applied, commit, ref, repository, endpoints, unresolved, diff: { counts, added, removed, changed }, proposals: { drafted, revised, unchanged, recommendations, deferred, stale, withdrawn } }
```

Events fan out through Redis pub/sub when Redis is up (multi-instance), in-process otherwise.

## Implementation notes and deviations

These describe what the server actually does where it differs from, or is more specific than, the sections above.

- **Behavior import** (`POST /v1/behavior/import`): no multipart. Send either a JSON body `{applicationId, format, data}` (8 MB per request; upload larger logs in parts) or the raw log as a text body with `?applicationId=&format=`.
- **Vulnerability ingest** response carries an extra `rejected` count (advisories that failed normalization).
- **QuarantineView** adds `bundleRevision` (the bundle that carries the containment policy).
- **`POST /v1/policy-bundles/keys/rotate`** requires a platform operator (see Conventions) in addition to the scope; a denied attempt is audited.
- **Unhandled failures** return 500 with code `internal_error` in the standard envelope; the cause is only logged.
- **Slack interactions**: the button `value` must be JSON `{approvalId, actionHash, tenantId}`. The request must carry a valid Slack signature for that tenant's signing secret, and the Slack user must be listed in the integration's `approverSlackUserIds`; otherwise 401/403 and nothing is decided.
- **Lists without pagination**: policy versions and incident timeline return every row with `nextCursor: null`.
- **Automatic authority grants** always get the default blast-radius limits (5 endpoints, 100 sessions, 10 actions/hour, 24 h) unless the grant sets tighter ones.
- **Policy submit under automatic authority** records an approval row already in `approved` state (decided by `authority:automatic`), so activation still requires a bound approval for that revision and action hash.
- **Validate**: `backtest` is `null` when the verification engine is unavailable or there are no recorded events for the application.
- **Engine-backed routes** (vulnerability matching, exception translation, advisory fetch) degrade instead of failing the server while the corresponding workspace package is not installed: behavior and vulnerability routes answer 503 `unavailable`, scheduled advisory ingest reports `engine: "unavailable"`, and `POST /v1/policies/exceptions/translate` answers 200 with `provider: "unavailable"` and no proposal.
- **Event stream**: `GET /v1/events/stream` does not accept `?access_token=`: browsers reach it through the dashboard's server-side proxy (`apps/dashboard/src/app/api/events/route.ts`), which sets the header. Agent keys are rejected (401). Events for other tenants, or for applications the token cannot see, are never written to the stream.
- **Rate limiting** is per process (in memory), not shared across instances.

