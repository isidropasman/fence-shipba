# Acceptance criteria

Use a disposable local application and synthetic identities. Run from the workspace root. Suite references indicate coverage to inspect, never a recorded pass. **Pending** means a missing end-to-end assertion or service check. A successful command with zero executed tests does not count.

## Verification commands

| Key | Command | Evidence |
|---|---|---|
| R | `pnpm --filter @immune/node test` | runtime.test.ts, built CJS/ESM preloads, test HTTP control plane, invalid bundles, stale cache and Express isolation |
| P | `pnpm --filter @immune/policy-engine test` | engine.test.ts, route/method scope, hooks, shadow and conflicts |
| S | `pnpm --filter @immune/security test` | bundle.test.ts, signature, version, tenant and replay |
| L | `pnpm --filter @immune/enforcer-sdk test` | local.test.ts, scoped fallback and rollback |
| B | `pnpm --filter @immune/behavioral-engine test` | ingestion.test.ts and model.test.ts, normalization, exclusions, workflows, risk and proposals |
| H | `pnpm --filter @immune/behavioral evaluate` | [chronological synthetic holdout](tests/behavioral/RESULTS.md), compare high-risk sessions against simple velocity |
| V | `pnpm --filter @immune/verification test` | replay.test.ts, label accounting, missing context and shadow denominator |
| A | `pnpm --filter @immune/vulnerability-intelligence test` | intelligence.test.ts, recorded feeds, replay, matching, mitigation and cursors. A skipped OSV test is no live evidence. |
| E | `pnpm --filter @immune/enforcer-cloudflare --filter @immune/enforcer-vercel test` | http-adapter.test.ts in each package uses injected HTTP responses |
| T | `pnpm --filter @immune/integration-slack test` | slack.test.ts, signatures, action binding, user mapping and in-memory outbox |
| I | `pnpm --filter @immune/incident-engine test` | engine.test.ts, transitions, correlation, containment, restoration, remediation context |

## Phase gates from SPEC §33

| Phase | Observable pass condition | Check |
|---|---|---|
| 1 Foundation | One running Node instance registers, emits telemetry, activates a newer signed quarantine without a PID change, rejects the scoped request before dispatch and serves a control route. Dashboard reflects the revision. | P, S, L, R. A and C for HTTP, dashboard confirmation pending |
| 2 Behavioral | Two different input histories produce different observed transition counts and explainable candidate evidence. Review, approve and observe shadow matches without blocking. | B, H, V. UI approval journey pending |
| 3 Global | Before any controlled request, match an installed version, exclude a fixed version, preserve provenance and restrict mitigation to supported evidence. Distribute only after authorization. | A, S. A6–A8 |
| 4 Response | Fold repeated signals into one open incident. Require permission for intervention. Retrieve the same incident through Slack context, timeline and MCP. | I. B9–B10 and C6 with M |
| 5 Verification | Record version, synthetic fixture, controlled reproduction, security result and legitimate regression result. A failed, incomplete or inconclusive run cannot establish successful remediation. | I for checklist. D for container and verification checks |
| 6 Edge | For each provider, reject unsupported semantics, preserve unrelated rules, reconcile duplicate deploys to one owned rule and remove only that rule. | E for HTTP doubles. Live provider verification pending |
| 7 Product | Complete onboarding, review a proposal, inspect workflows, timeline and permissions, run all demos, review isolation checks and record benchmark workload and results. Target median evaluation <1 ms and added p99 <5 ms. | `pnpm typecheck`, `pnpm lint`, `pnpm test` are prerequisites. [Performance run](tests/performance/RESULTS.md) via `pnpm --filter @immune/performance bench`. UI and demos pending |

## Connected checks

In each table, every numbered row also maps to the matching numbered test in the named file. Run the files individually against the disposable local stack. Some tests combine two step numbers. Inspect skips, which do not satisfy a gate, and check the actual assertions. A test that only reads an existing record does not prove it was created by that scenario.

* A runs `pnpm --filter @immune/tests-e2e exec vitest run demo-a.test.ts`.
* B runs `pnpm --filter @immune/tests-e2e exec vitest run demo-b.test.ts`.
* C runs `pnpm --filter @immune/tests-e2e exec vitest run demo-c.test.ts`.
* M runs `pnpm --filter @immune/mcp-server test` with a test control-plane transport.
* D runs `pnpm --filter @immune/appclone test`. Build the fixture with `pnpm --filter @immune/demo-app docker:build` first. Confirm Docker cases actually execute.

## Demo A · replayed advisory

| Step | Required observation | Check |
|---|---|---|
| A1 | Import a labeled fixture and preserve replay provenance on repeated ingestion. | A |
| A2 | Identify affected package and exact version in the application inventory. | A |
| A3 | Record presence separately from reachability and list missing evidence. | A |
| A4 | Generate a scoped draft only for a reviewed template. | A |
| A5 | Verify static validity and record validation limitations. | A, P |
| A6 | Bind authority to that revision and observe a new active bundle. | A6 |
| A7 | Record activation before the first controlled test and denial only on the protected side. | A7 |
| A8 | A legitimate request still succeeds on both sides. | A8, confirm both sides |
| A9 | Retrieve an exposure or incident pointing to the advisory and application. | A9 |
| A10 | Show component, fix guidance, uncertainty and remaining verification work. | I and A10 for upgrade guidance |

## Demo B · authenticated session

| Step | Required observation | Check |
|---|---|---|
| B1 | Parse synthetic history and reconcile accepted, duplicate and rejected records. | B |
| B2 | Display workflow edges with measured counts and concurrent bursts. | B and B2, visual confirmation pending |
| B3 | Separate roles and actor types and report cohort sample size. | B |
| B4 | Derive a shadow proposal with historical evidence. | B |
| B5 | Capture an authorized, single-use approval for this revision. | B5, replay rejection pending |
| B6 | A shadow match records evidence and leaves the request available. | P, V and B6. Verify an actual shadow match separately |
| B7 | Score an authenticated anomalous session above threshold and report legitimate holdout impact separately. | H |
| B8 | After approval, stop a protected operation before its side effect. | R for operation hook, B5–B8 |
| B9 | Capture one correlated notification in Slack or the labeled local outbox. | T for local library, B9 for outbox |
| B10 | Retrieve the structured incident with affected scope and timeline. | I for engine, B10 for persisted timeline |

## Demo C · quarantine and recovery

| Step | Required observation | Check |
|---|---|---|
| C1 | Record a controlled local violation and any prior effects. | C1 and C4 |
| C2 | Correlate a signal with an incident ID. | I |
| C3 | Publish a scoped quarantine and confirm per-instance activation. | C3, compare with fleet inventory |
| C4 | Confirm generic 503 and no additional protected handler effect. | R, C4 |
| C5 | Confirm an unrelated route remains available. | P and R, C5 |
| C6 | Read the same incident and remediation requirements via MCP. | C6 and M |
| C7 | Identify a distinct fixed revision with a reproducible change. | C7 checks context. D compares the two builds |
| C8 | Run security and regression checks and attach both results. | C8 and D |
| C9 | Identify the fixed serving deployment and verify old instances drained. | pending |
| C10 | Refuse each incomplete checklist, then authorize restoration and verify successful legitimate traffic. | I for gate, connected restoration pending |
| C11 | Resolve after verification and retain earlier effects in the timeline. | I for transitions, journey pending |

For each connected demo retain run ID, target app, revision, timestamps, responses and corresponding evidence IDs. Compare the same synthetic workload on both sides. Never infer verified enforcement from a successful publish response.
