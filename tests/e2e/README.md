# End-to-end demos (SPEC §31)

Three Vitest suites, one numbered `it` per demo step, asserting through public surfaces only: control-plane REST (`docs/architecture/API.md`), the Ledgerly apps over HTTP (`apps/demo-app/README.md`), the Slack local outbox and the MCP server. A step whose dependency is not up is **skipped with the reason on stderr** (`SKIPPED "<step>": waits on …`); nothing is faked.

## From a clean checkout

```bash
pnpm install
pnpm infra:up                                   # Postgres :55480, Redis :56380
pnpm seed                                       # writes .env.generated (stream D)
pnpm --filter @immune/control-plane start &     # :4100
pnpm --filter @immune/mcp-server start &        # :4300 (Demo C steps 6 and 8)
pnpm --filter @immune/demo-app start &          # Ledgerly :4201 (no Immune) and :4202 (agent preloaded)
pnpm --filter @immune/demo-app docker:build     # image for AppClone (Demo C step 8); without Docker the low-isolation process runner is used
pnpm --filter @immune/appclone build:harness
```

Start the control plane before the demo app so the agent registers on boot.

```bash
pnpm --filter @immune/tests-e2e exec vitest run demo-a.test.ts   # proactive vulnerability protection
pnpm --filter @immune/tests-e2e exec vitest run demo-b.test.ts   # authenticated suspicious behavior
pnpm --filter @immune/tests-e2e exec vitest run demo-c.test.ts   # endpoint quarantine and recovery
pnpm --filter @immune/tests-security test                        # SPEC §32 security tests
pnpm --filter @immune/appclone test                              # sandbox isolation + verification workflow (real Docker)
```

Each suite resets the Ledgerly instances it uses (`POST /__demo/reset`). Demo state in the control plane accumulates; re-seed for a pristine run.

## Notes

- Demo C replaces the protected instance mid-suite (`restartProtected` in `helpers.ts`): it stops whatever listens on :4202 and starts the fixed build (`FIXED=1`, deployment `ledgerly-2.3.1-fixed`), then puts the affected build back when the suite ends. Steps 3 and 9 can each take up to ~90 s: a replaced instance still counts as a live agent until `IMMUNE_AGENT_LIVE_MS` (90 s) passes.
- Demo A and Demo B revoke the policy they enforced when they finish. A suite aborted half-way can leave an enforcing policy or an open quarantine behind; the next run of the same demo then observes that leftover instead of its own. Revoke / restore it through the API (or use a fresh database) before re-running.
- Demo A first runs `legit-check` so the agent reports `PUT /settings` with `application/json`: the mitigation is scoped only to routes where JSON bodies were observed.
- Demo A step 1 ingests the published OSV record for GHSA-jf85-cpcp-j695 through the `fixture` source, so it is labelled `replayed: true`. The catalogue stores it under its CVE id; `?q=` also matches aliases.
- Demo B replays the fixture history shifted to end one hour ago (baselines look at most 90 days back) and uploads it in 10 000-event parts (8 MB body limit).
