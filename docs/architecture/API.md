# Immune control plane — HTTP API

Base URL `http://localhost:4100`. Served by `apps/control-plane` (stream D). Types named in `code` without a definition here are exported by `@immune/shared-types` or `@immune/policy-schema`. Timestamps are epoch milliseconds (numbers). All bodies are JSON unless stated.

## Conventions

**Auth** — `Authorization: Bearer <token>`. Prefix decides the principal:

| Prefix | Principal | May call |
|---|---|---|
| `immune_ak_` | agent key, bound to one application | only the "Agent-facing" routes |
| `immune_ut_` | user token: role + scopes | everything under "User-facing"; effective scopes = token scopes ∩ role scopes |
| `immune_mcp_` | MCP token: scopes + application allow-list | same routes as a user token, limited to its scopes and allow-listed applications (others → 404) |

Role → max scopes: `owner`,`admin` all; `security` all except `authority:write`,`integrations:write`; `developer` `read`,`verification:request`,`restoration:request`; `viewer` `read`.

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

## Agent-facing (agent key)

| Route | Request | Response |
|---|---|---|
| `POST /v1/agents/register` | `AgentRegisterRequest` | `200 AgentRegisterResponse` |
| `GET /v1/policy-bundles/current?applicationId=&after=<revision>&agentId=` | — (`agentId` optional; when present the bundle is recorded as `distributed` to that agent) | `200 SignedBundle` \| `204` when no revision > `after` |
| `POST /v1/policy-bundles/ack` | `BundleAck` | `204` |
| `POST /v1/telemetry` | `TelemetryBatch` | `202 { accepted: { events, enforcement, endpoints }, droppedEvents }` |
| `POST /v1/agents/heartbeat` | `AgentHeartbeat` | `204` |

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
| `GET /v1/applications/:id/install` | | `{ applicationId, controlPlaneUrl, packageName: "@immune/node", env: Record<string,string>, commands: { install, commonjs, esm }, snippet: string }` (`IMMUNE_API_KEY` is a placeholder; use `/agent-keys`) |
| `POST /v1/applications/:id/agent-keys` | `{ label? }` | `201 { id, key, label, createdAt }` |
| `POST /v1/applications/:id/pause` | `{ reason? }` | `{ application, bundleRevision }` (authority: none; scope `policies:write`; ships `protectionPaused: true`) |
| `POST /v1/applications/:id/resume` | | `{ application, bundleRevision }` |

### Deployments, agents, inventory, endpoints — `read`

```ts
Deployment = { id, tenantId, applicationId, externalId: string, appVersion: string|null, gitCommit: string|null, containerImage: string|null, firstSeenAt, lastSeenAt, agentCount }
Agent = { id, tenantId, applicationId, deploymentId: string|null, instanceId, agentVersion, runtime: {name,version,platform,arch}, moduleSystem, frameworks: {name,version?}[], capabilities: string[], unsupported: string[],
          status: "live"|"stale"|"offline", activeBundleRevision: number, bundleStale: boolean, protectionPaused: boolean, queueDepth: number, droppedEventsTotal: number, evalP50Us: number|null, evalP99Us: number|null, registeredAt, lastSeenAt }
InventoryItem = { id, applicationId, deploymentId: string|null, name, version, ecosystem: "npm", direct: boolean|null, source: "runtime"|"lockfile"|"sbom", firstSeenAt, lastSeenAt }
Endpoint = { id, applicationId, method, route, hits: number, firstSeenAt, lastSeenAt, sensitivity: Sensitivity|null, quarantined: boolean }
```

`status`: `live` = heartbeat/telemetry within 90 s, `stale` within 10 min, else `offline`.

| Route | Response |
|---|---|
| `GET /v1/deployments?applicationId=` | `Page<Deployment>` |
| `GET /v1/deployments/:id` | `Deployment` |
| `GET /v1/agents?applicationId=&status=` | `Page<Agent>` |
| `GET /v1/agents/:id` | `Agent` |
| `GET /v1/inventory?applicationId=&source=&q=` | `Page<InventoryItem>` |
| `POST /v1/inventory/import` (`integrations:write`) `{ applicationId, format: "package-lock"\|"cyclonedx"\|"dependencies", data: object\|string }` | `201 { imported: number, source: "lockfile"\|"sbom", exposuresCreated: number }` |
| `GET /v1/endpoints?applicationId=` | `Page<Endpoint>` (most hits first) |

### Vulnerabilities and exposures

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/vulnerabilities?q=&knownExploited=` | `read` | | `Page<Vulnerability>` |
| `GET /v1/vulnerabilities/:id` | `read` | | `Vulnerability & { exposures: Exposure[] }` (exposures of the caller's tenant) |
| `POST /v1/vulnerabilities/ingest` | `integrations:write` | `{ source: "osv"\|"ghsa"\|"nvd"\|"kev"\|"epss"\|"fixture", advisories?: unknown[] }` (`advisories` = inline raw advisories, normalized by the source's parser) | `{ source, ingested, updated, exposuresCreated, replayed: boolean, engine: "vulnerability-intelligence"\|"unavailable" }` |
| `GET /v1/exposures?applicationId=&status=&vulnerabilityId=` | `read` | | `Page<Exposure>` |
| `GET /v1/exposures/:id` | `read` | | `Exposure` |
| `POST /v1/exposures/:id/propose-mitigation` | `policies:write` | | `{ exposure: Exposure, class: MitigationClass, policy: Policy\|null (DRAFT), limitations: string[] }` |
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

`Policy` as in `@immune/policy-schema`. Server-assigned: `id`, `revision`, `tenantId`, `status`, `mode`, `requiresApproval`, `createdAt`, `validation`.

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/policies?applicationId=&status=&category=` | `read` | | `Page<Policy>` |
| `GET /v1/policies/:id` | `read` | | `Policy` |
| `GET /v1/policies/:id/versions` | `read` | | `Page<{ revision, status, at, actor, policy: Policy }>` (one entry per stored change) |
| `POST /v1/policies` | `policies:write` | `{ applicationId, proposal: PolicyProposal, source?: Policy["source"], supersedes?: string, incidentId?: string }` | `201 Policy` (DRAFT, `mode` = `proposal.suggestedMode`) |
| `PATCH /v1/policies/:id` | `policies:write` | `{ proposal: PolicyProposal }` — only in DRAFT / VALIDATION_FAILED / REJECTED; bumps `revision`, status → DRAFT | `Policy` |
| `POST /v1/policies/:id/validate` | `policies:write` | | `{ policy: Policy (VALIDATED \| VALIDATION_FAILED), static: { ok, issues: ValidationIssue[], hook, requiredFields, edgeRepresentable }, conflicts: ValidationIssue[], backtest: BacktestReport\|null }` |
| `POST /v1/policies/:id/simulate` | `policies:write` | `{ windowDays?: number }` | `{ available: boolean, backtest: BacktestReport\|null, limitations: string[] }` (does not change status) |
| `POST /v1/policies/:id/submit` | `policies:write` | `{ note? }` | `{ policy: Policy, approval: Approval\|null }` — VALIDATED → PENDING_APPROVAL with an approval, or → APPROVED with `approval: null` when authority is `automatic` for the policy's action |
| `POST /v1/policies/:id/shadow` | `policies:write` | | `{ policy: Policy (SHADOW), bundleRevision }` — from APPROVED or ENFORCING |
| `POST /v1/policies/:id/enforce` | `policies:write` | | `{ policy: Policy (ENFORCING), bundleRevision }` — from APPROVED or SHADOW; needs a decided approval bound to the current revision + action hash, else 403 `authority_forbidden` |
| `POST /v1/policies/:id/revoke` | `policies:write` | `{ reason? }` | `{ policy: Policy (REVOKED), bundleRevision: number\|null }` |
| `POST /v1/policies/:id/rollback` | `policies:write` | `{ reason? }` | `{ policy: Policy, bundleRevision }` — ENFORCING → SHADOW; SHADOW → REVOKED |
| `POST /v1/policies/exceptions/translate` | `policies:write` | `{ applicationId, text }` | `{ provider: string, proposal: PolicyProposal\|null, policy: Policy\|null (DRAFT), limitations: string[] }` |

Illegal status change → 409 `illegal_transition`. `supersedes`: when the new policy reaches SHADOW/ENFORCING the named policy moves to SUPERSEDED in the same bundle revision. Action hash = `sha256(canonicalJson({ policyId, revision, bundled: <BundledPolicy projection without mode> }))`, hex.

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
| `POST /v1/policy-bundles/keys/rotate` (`authority:write`) | `{ published: keyId, activated: keyId\|null }` — first call publishes a `next` key in `trustedKeys`; second call activates it and retires the old one |

### Approvals

```ts
Approval = { id, tenantId, applicationId, kind: "policy-activation"|"quarantine"|"restoration",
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

`Quarantine` as in shared-types. Responses add `reviewOverdue: boolean` (a passed `reviewAt` only flags; it never restores) and `distribution: BundleSummary["distribution"] | null`.

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/quarantines?applicationId=&state=&incidentId=` | `read` | | `Page<QuarantineView>` |
| `GET /v1/quarantines/:id` | `read` | | `QuarantineView` |
| `POST /v1/quarantines` | `quarantines:write` | `{ applicationId, incidentId?, scope: PolicyScope (needs ≥1 of routes/operations), reason, operationalImpact?, reviewInHours? (default 24), owner?, severity?, confidence? }` | authority `allowed` → `201 { status: "quarantining", quarantine: QuarantineView (QUARANTINING), policy: Policy, approval: null, bundleRevision }`; `needs-approval` → `202 { status: "pending-approval", quarantine (THREAT_IDENTIFIED), policy (PENDING_APPROVAL), approval: Approval, bundleRevision: null }`; `forbidden` → 403 |
| `PATCH /v1/quarantines/:id/checklist` | `incidents:write` | any of `{ fixImplemented, securityTestsPass, regressionTestsPass, fixedVersionDeployed, vulnerableInstancesDrained }` (booleans) + `evidence?: string` | `QuarantineView` |
| `POST /v1/quarantines/:id/request-restoration` | `restoration:request` | `{ note? }` | `202 { status: "pending-approval", quarantine: QuarantineView, approval: Approval, missing: string[] }` (approving it sets `restorationAuthorized`) |
| `POST /v1/quarantines/:id/restore` | `quarantines:write` | | `{ quarantine: QuarantineView (RESTORED), policy: Policy (REVOKED), bundleRevision }`; 409 `checklist_incomplete` unless all six items are true; 403 `authority_forbidden` if `restore-endpoints` is `never` |

State follows agent acks of the bundle revision carrying the quarantine policy: all live agents `active` → `QUARANTINED`; some → `PARTIALLY_QUARANTINED`; all rejected → `QUARANTINE_FAILED`. With zero live agents it stays `QUARANTINING`. Omitted `incidentId` creates a manual incident. The quarantine policy is `category: "endpoint-quarantine"`, `action: quarantine`, `mode: enforce`, `priority: 1000`.

### Verifications

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/verifications?applicationId=&incidentId=` | `read` | | `Page<VerificationJob>` |
| `POST /v1/verifications` | `verification:request` | `{ applicationId, kind, incidentId?, target: VerificationJob["target"] }` | `201 VerificationJob` (`queued`) |
| `GET /v1/verifications/:id` | `read` | | `VerificationJob` |
| `POST /v1/verifications/:id/result` | `verification:request` | `{ status: "running"\|"completed"\|"failed"\|"timed-out", result?, securityTestsPass?, regressionTestsPass?, evidence?, limitations? }` | `VerificationJob` — a completed job linked to an incident copies the two test flags into that incident's quarantine checklists |

### Integrations

| Route | Scope | Request | Response |
|---|---|---|---|
| `GET /v1/integrations` | `read` | | `{ slack: { connected, mode: "local-outbox"\|"web-api", channel: string\|null }, github: { connected }, cloudflare: { connected }, vercel: { connected } }` |
| `POST /v1/integrations/:provider/connect` (`slack`\|`github`\|`cloudflare`\|`vercel`) | `integrations:write` | `{ config: Record<string,string> }` (slack: `botToken`, `signingSecret`, `channel`) | `{ provider, connected: true }` |
| `DELETE /v1/integrations/:provider` | `integrations:write` | | `204` |
| `GET /v1/integrations/:provider/status` | `read` | | `{ provider, connected, mode?, detail? }` |
| `GET /v1/integrations/slack/local-outbox?limit=` | `read` | | `{ items: { id, at, channel, text, blocks: unknown[], incidentId: string\|null, approvalId: string\|null }[] }` newest first |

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

`GET /v1/events/stream?applicationId=` — `text/event-stream`. Auth by header, or `?access_token=<token>` for browser `EventSource`. Each message: `id: <id>`, `event: <type>`, `data: SecurityEvent`. Comment `: ping` every 15 s. `Last-Event-ID` is not replayed.

```ts
SecurityEvent = { id: string, type: SecurityEventType, tenantId: string, applicationId: string|null, at: number, data: Record<string, unknown> }
SecurityEventType = "enforcement"        // data: EnforcementRecord & { agentId }
                  | "incident.created" | "incident.updated"      // data: { incident: Incident }
                  | "quarantine.updated"                         // data: { quarantine: Quarantine }
                  | "policy.updated"                             // data: { policyId, status, revision, category, title }
                  | "bundle.published"                           // data: { revision, policyCount, protectionPaused, reason }
                  | "bundle.ack"                                 // data: { revision, agentId, status }
                  | "approval.created" | "approval.decided"      // data: { approval: Approval }
                  | "agent.registered"                           // data: { agentId, instanceId }
```

Events fan out through Redis pub/sub when Redis is up (multi-instance), in-process otherwise.

## Implementation notes and deviations

These describe what the server actually does where it differs from, or is more specific than, the sections above.

- **Behavior import** (`POST /v1/behavior/import`): no multipart. Send either a JSON body `{applicationId, format, content}` or the raw log as a text body with `?applicationId=&format=`.
- **Vulnerability ingest** response carries an extra `rejected` count (advisories that failed normalization).
- **QuarantineView** adds `bundleRevision` (the bundle that carries the containment policy).
- **`POST /v1/policy-bundles/keys/rotate`** requires the `owner` or `admin` role in addition to the scope.
- **Unhandled failures** return 500 with code `internal_error` in the standard envelope; the cause is only logged.
- **Slack interactions**: the button `value` must be JSON `{approvalId, actionHash, tenantId}`. The request must carry a valid Slack signature for that tenant's signing secret, and the Slack user must be listed in the integration's `approverSlackUserIds`; otherwise 401/403 and nothing is decided.
- **Lists without pagination**: policy versions and incident timeline return every row with `nextCursor: null`.
- **Automatic authority grants** always get the default blast-radius limits (5 endpoints, 100 sessions, 10 actions/hour, 24 h) unless the grant sets tighter ones.
- **Policy submit under automatic authority** records an approval row already in `approved` state (decided by `authority:automatic`), so activation still requires a bound approval for that revision and action hash.
- **Validate**: `backtest` is `null` when the verification engine is unavailable or there are no recorded events for the application.
- **Engine-backed routes** (vulnerability matching, exception translation, advisory fetch) degrade instead of failing the server while the corresponding workspace package is not installed: behavior and vulnerability routes answer 503 `unavailable`, scheduled advisory ingest reports `engine: "unavailable"`, and `POST /v1/policies/exceptions/translate` answers 200 with `provider: "unavailable"` and no proposal.
- **Event stream**: `GET /v1/events/stream` also accepts `?access_token=` because `EventSource` cannot set headers. Agent keys are rejected (401). Events for other tenants, or for applications the token cannot see, are never written to the stream.
- **Rate limiting** is per process (in memory), not shared across instances.

