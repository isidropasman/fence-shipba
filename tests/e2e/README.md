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

## Known gaps

- Demo C steps 9–11 (fixed deployment observed, restoration, resolution) are written as explicit skips: they need the protected instance restarted as the fixed build (`start:fixed`) mid-suite and the control plane's deployment view.
- Demo C steps 6 and 8 pick the MCP tool by name pattern (`/incident/`, `/verif/`) because the tool list was not final when this was written; tighten to exact names once `apps/mcp-server` settles.
- Demo A step 1 ingests the published OSV record for GHSA-jf85-cpcp-j695 through the `fixture` source, so it is labelled `replayed: true`.
