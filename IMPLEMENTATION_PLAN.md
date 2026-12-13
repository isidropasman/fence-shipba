# Dependency-ordered implementation plan

This is a source inventory, not a release sign-off. **Implemented** means the referenced implementation exists. **Partial** means a dependency or integration is outstanding. Tests and journey gates are tracked in [acceptance criteria](ACCEPTANCE_CRITERIA.md). Ownership follows [CONTRACTS.md](docs/architecture/CONTRACTS.md).

## 1. Freeze the shared contracts

Implemented in `packages/{policy-schema,policy-engine,security,shared-types}/src/index.ts`. The wire vocabulary, transition graphs, compilation, evaluation, signing and verification must remain compatible while streams work in parallel. Engine and signature suites exercise foundation behavior. A DTO is not an implementation of its route.

## 2. Parallel workstreams

| Stream | Deliverables and current state | Integration dependency |
|---|---|---|
| A · runtime | Partial. HTTP(S) patch, inventory, local enforcer, dual build, registration, cache and bounded export exist. | D for real registration and polling, B for embedded scoring, G for traffic. |
| B · behavior | Implemented as libraries. Parsers, workflows, profiles, drift, scorer, proposals, backtest, shadow summaries and a chronological synthetic evaluation exist. | D owns persistent promotion and F owns review. |
| C · intelligence and edge | Partial. Inventory parsers, feed adapters, alias merging, semver matching and curated proposals, AI role wrappers and a Cloudflare translator exist. | A for provider interface, D for persisted exposures and dispatch. |
| D · control | Partial. Compose, environment defaults, Drizzle schema, migration, demo seed and [HTTP contract](docs/architecture/API.md) exist. | Bind tenant, authenticate, persist transitions, publish snapshots and reconcile workers before connected demos. |
| E · response | Partial. Incident and quarantine library, store contract, in-memory store, remediation builder and Slack clients exist. | D for persistence, authorization and API-backed integrations. |
| F · dashboard | Partial. Next.js client and server-side API access under `apps/dashboard/src`. | Depends on D API and G demo processes. |
| G · demo and verification | Partial. Ledgerly apps, control endpoints and synthetic scenario drivers exist. Connected demo and isolated verification evidence pending. | A, B, C, D and E provide real observations, decisions and recovery. |
| H · engineering documentation | In progress. Threats, invariants, ADRs, architecture and phase gates precede installation, operations and final gap review. | Recheck every command against scripts and every guarantee against code. |

## 3. Integrate in dependency order

1. Boot the stores, migrate and seed. Verify application-bound registration, authorization failures and isolation with two tenants.
2. Run one long-lived HTTP process, publish a signed rule and confirm an acknowledgement and actual scoped denial. Repeat while disconnected and after restart.
3. Join imports, baseline promotion and vulnerability evidence to drafts. Validate, simulate, approve, shadow and enforce. Check concurrent updates, pause and rollback.
4. Join incident signals to notifications and MCP. Compare desired state to each agent before declaring containment. Bind verification evidence to deployment and authorization before withdrawal.
5. Exercise adapters independently of local enforcement. Record fake and live results separately. Inspect dashboard failure states and run workspace checks.

## 4. Reproduce the journeys

Run A, B and C against isolated synthetic state using the [demo gates](ACCEPTANCE_CRITERIA.md). Collect real test, performance and reliability evidence. A passing library suite cannot close a missing connected step. The orchestrator owns the consolidated test and benchmark reports.
