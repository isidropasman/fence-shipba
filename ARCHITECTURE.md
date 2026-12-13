# Immune architecture

The four planes describe responsibilities. Several are libraries in the same process. The diagram shows intended connections. Use the [implementation inventory](IMPLEMENTATION_PLAN.md) to distinguish available components from pending wiring and the [HTTP contract](docs/architecture/API.md) for DTOs.

```text
client → optional existing edge → Node HTTP(S) listener → application
                                  │ request → identity → operation
                                  │ local compiler, session risk, cache    DATA
                                  │
                 inventory, telemetry, acks ↑   ↓ signed snapshot
                                  │
dashboard / MCP / Slack → control API ↔ PostgreSQL                        CONTROL
                           │   │      ↔ Redis / worker
                           │   └→ authority, approvals, signing, incidents
                           │                            ↕ evidence
advisories + inventory → matching → proposals     backtest / shadow
historical events → cohorts → candidate profile   controlled AppClone
                         INTELLIGENCE                VERIFICATION
```

## Data plane and distribution

1. The register entry starts initialization asynchronously. Explicit initialization installs HTTP and HTTPS request dispatch unless disabled. Control restores a local snapshot using an API-key HMAC, the cached registration schema and signature verification. A cold start without valid state has an empty enforcer. Waiting for initialization alone does not prove protection.
2. The inventory walker resolves installed manifests starting at the entry point, up to 5,000 dependencies and 16 framework observations. This evidence cannot establish that code ran. Registration returns the tenant, agent ID, trusted keys, pseudonym key and polling intervals. Protect this channel as a trust root.
3. Desired state contains one application's shadow and enforcing projections, optional approved profile and pause bit. The agent polls for a revision greater than its own. A 204 leaves it unchanged. The receipt revision is decoded before authentication for reporting. Only verifyBundle authenticates the payload, checks app, tenant, monotonicity, notBefore and minimum version. Unknown key triggers another registration and retry.
4. LocalNodeEnforcer.replace compiles the complete set before swapping. A duplicate ID, static rejection, unsupported session counter or more than 2,000 entries prevents replacement. The scorer persists only across the same baseline ID and revision. Cache writes use a temporary file and rename. Persistence failure can leave memory ahead of disk. Each instance needs private storage.
5. Received, active and rejected acknowledgements and heartbeat state are different observations. An active acknowledgement does not exercise the handler. Compare the desired revision with **every serving instance**, including those missing heartbeats, then run a scoped legitimate and denied check. Roll back by issuing a newer snapshot.

See [bundle decision](docs/adr/004-bundles.md), [signature decision](docs/adr/005-signatures.md) and `packages/node-agent/src/control.ts`.

## Request and telemetry flow

AsyncLocalStorage binds request state. The earliest sufficient hook selects each rule. An identity or operation hook happens only if the application calls it. Method buckets and wildcard candidates are filtered by scope and three-valued predicates. Higher action rank wins, then category, higher priority and lexicographically smaller policy ID. Only named application and behavioral matches can be suppressed. Shadow matches stay observable. The application retains final responsibility for granting access.

The request hook sees socket IP, URL and headers locally. When required, inspectJson collects top-level JSON object keys within the configured byte limit. Compressed, oversized, already buffered and non-JSON bodies may supply no keys. The stream still belongs to the app. A block before headers returns generic JSON. After headers, the agent can destroy an unfinished response. It cannot recall bytes, interrupt earlier operations or undo side effects.

On finish or close the agent records a normalized route, method, timing, status (499 on premature close), optional content lengths and trace metadata. Business events are separate observations with the same request ID. Identity and operation calls can both advance risk. Identifiers are keyed by namespace before export. Avoid secrets in URLs, roles, action names and labels. Arbitrary path segments can survive normalization.

BatchExporter defaults to 8,192 items, batches of 500 and a three-second timeout. It drops oldest on overflow and backs off after failure. Successful telemetry expects 202. Queue contents are process-local and shutdown attempts a flush. Drops, retries and missing identity affect both learning and incident evidence. Heartbeats report queue, losses, evaluation percentiles, resident memory, pause and stale state.

## Intelligence and verification

* `packages/behavioral-engine/src` parses JSON, NDJSON, CSV and OTLP, groups concurrent operations into bursts and builds transition statistics, robust distributions and actor/role cohorts. A candidate can exclude labeled sessions and requests. compareBaselines and detectDrift surface changes. Review exclusions before promotion. Proposals default to shadow.
* Runtime risk uses bounded local history with decaying signals. Scores ≥35 are elevated and ≥65 high. Application fallback reduces confidence. A score alone cannot mandate intervention. Distributed session state is planned. See [risk decision](docs/adr/007-risk.md).
* `packages/vulnerability-intelligence/src` normalizes source records, merges aliases, matches npm versions and distinguishes runtime from imported dependencies. A runtime match with an associated route can indicate likely reachability. The curated classifier can return partial mitigation or no proposal. Historical fixtures must remain labeled.
* `packages/ai/src/index.ts` implements five recommendation roles. Workflow fences untrusted input, budgets provider calls and caches scoped results. Synthesis may select a supplied non-allow candidate only after static validation and forces shadow. The local fallback needs no provider key. A caller must explicitly supply a provider and budget for remote use.
* `packages/verification/src/index.ts` replays ordered events against a single rule and profile. Labels distinguish legitimate, malicious and unknown matches. Missing context and normalized paths constrain conclusions. Shadow match counts need an evaluation denominator for a rate. Neither predicts what a blocked user would do next. Controlled verification belongs outside the production request path.
* `packages/appclone/src/verification.ts` compares baseline and candidate envelopes. No baseline reproduction yields no mitigation claim. Failure to stage a scenario is insufficient fidelity. A missing candidate acknowledgement is inconclusive. Only a reproduced baseline followed by a passing security check and legitimate workflow yields mitigation verified under tested conditions. Docker defaults to one CPU, 512 MiB, 256 processes, UID/GID 1000, read-only root and network none. An explicitly internal Docker network is also possible. The process runner only scrubs environment and limits time. It cannot isolate untrusted code.

## Authorization

The control plane's `services/authority.ts` selects the latest unrevoked grant for tenant, application and action. An expired selection falls back to DEFAULT_AUTHORITY. Never forbids, ask-first requires review and automatic compares severity, confidence and impact against supplied limits. Defaults are five endpoints, 100 sessions, ten automatic uses per hour and 86,400 seconds. Explicit values override defaults. Missing counts and duration are treated as zero. The caller must estimate scope correctly. Exceeding a limit requires review.

The non-dry path requests a transaction-scoped advisory lock for automatic use, records allowed uses and writes an audit decision. The caller needs a transaction for the lock to protect the entire change. A dry run neither reserves capacity nor writes this audit event. Direct SDK calls are outside that gate.

The policy service checks static issues and conflicts against active policies. It can validate without a backtest when the profile or history is missing. Submission checks authorization and creates either a pending or an automatically approved record. Exceptions require review. Activation checks an approved hash binding that excludes mode, so a shadow approval can also cover enforcement. No mandatory shadow dwell time is encoded here.

## Lifecycle and recovery

The transition tables in `packages/policy-schema/src/index.ts` and `packages/shared-types/src/index.ts` define legal edges. The following are representative paths, not proof that each HTTP operation uses the library.

| Object | Forward path | Other edges |
|---|---|---|
| Policy | DRAFT → VALIDATING → VALIDATED → PENDING_APPROVAL → APPROVED → SHADOW → ENFORCING | Validation failure and rejection can return to draft. Automatic approval can skip pending. Approved can go directly to enforcement. Enforcement can return to shadow. Superseded and revoked are terminal. |
| Incident | DETECTED → INVESTIGATING → CONFIRMED → CONTAINING → CONTAINED → REMEDIATING → VERIFYING → RESOLVED | Early containment, inconclusive investigation, partial or failed containment, retry and dismissal are distinct. Resolved and dismissed can reopen into investigation. |
| Quarantine | THREAT_IDENTIFIED → CONTAINMENT_AUTHORIZED → QUARANTINING → QUARANTINED → REMEDIATION_IN_PROGRESS → VERIFYING → READY_FOR_RESTORATION → RESTORED | Healthy means no active quarantine. Partial and failed rollout need reconciliation. Verification can return to quarantine. Re-quarantine clears previous evidence in transitionQuarantine. |

The incident library correlates signals, tracks attempts on the timeline and separates pending publication from containment outcomes. A containment request needs an authorized scope. Monitor rollout and keep confirmed effects separate from potential impact. The pure transition functions reject AI actors. Their guarantees apply only to callers using them.

canRestore checks six true values independently of time. Confirm the fix, security tests, regression tests, fixed deployment, removal of vulnerable instances from service and restoration authority. Verify the provenance of each assertion. A missed review is an escalation. After policy withdrawal, verify the replacement revision and legitimate operation on each instance. Incident resolution and recovery of earlier damage are separate decisions.

## Isolation, persistence and failure

The organization tenant controls access to applications. The customer's internal tenant is an identity dimension represented by appTenantId in telemetry. Public vulnerability knowledge can be shared. Exposures, identities, evidence, grants and approvals require tenant and application checks. Agent keys are intended for one application. User roles constrain scopes and MCP adds an application allow-list. See [invariants](SECURITY_INVARIANTS.md) for tested boundaries.

`packages/db/src/schema.ts` links deployments, agents, dependencies and endpoints through application IDs. Tenant/app indexes support lookups. The exposure table joins applications to global vulnerability IDs. Bundle revisions are unique per app and receipts are keyed by app, revision and agent. The database holds global signing PEMs, organization pseudonym keys and integration configuration. Protect access to replicas and backups accordingly. The local dashboard uses one server-side bearer for proxied requests and has no per-viewer identity.

Compose persists PostgreSQL and Redis on named volumes. Cache files include registration secrets and signed state. Retention windows, cleanup coverage and incident procedures are tracked in [operations](docs/operations/README.md). Cache expiry marks stale state. A policy's own expiresAt stops its evaluation. No cached bundle means no local restriction. A pause still evaluates and reports shadow matches, so local counters may change.

A disconnected agent continues current rules. Export failure loses evidence under sustained load. A local evaluator exception defaults to scoped containment fallback, with limitations in [ADR 014](docs/adr/014-failure.md). HTTP upgrades, WebSockets and HTTP/2 are outside automatic dispatch. Streaming responses receive no frame inspection. Serverless suspensions can stop polling, flushing and heartbeats. Ephemeral storage and multiple workers fragment cache and session continuity. Do not infer framework support from inventory detection.
