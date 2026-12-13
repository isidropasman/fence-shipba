# Test report

- Fecha: 2026-12-13 (corrida de revisión, una sola pasada + un re-run donde se indica)
- Máquina: macOS Darwin 25.5.0 arm64 · Node v22.23.4 · pnpm 10.33.2
- Commit: `b86236f` **con working tree sucio** (otros dos agentes editaban `apps/control-plane`, `apps/worker`, `packages/node-agent`, `packages/db`, `tests/e2e` durante la corrida; ver `git status`)
- Infra: Postgres :55480 y Redis :56380 en Docker (ya levantados). Stack compartido vivo: control plane :4100, Ledgerly :4201/:4202, MCP :4300, dashboard :4000. El control plane y :4202 fueron reiniciados por otro agente durante la corrida (cambió el PID).
- `pnpm install`: no se corrió (`node_modules` ya presente).

## Typecheck y lint

| Comando | Resultado |
|---|---|
| `pnpm typecheck` | **OK**, exit 0, 32 paquetes "Done" |
| `pnpm lint` (`biome lint .`) | **FALLA**, exit 1, 5 errores en 265 archivos |

Errores de lint:

- `apps/dashboard/src/app/api/app/route.ts:16` — `noControlCharactersInRegex` (×2)
- `packages/integration-github/src/index.ts:364` — `noControlCharactersInRegex` (×2)
- `packages/policy-engine/src/index.ts:286` — `useValidTypeof` (`typeof v !== expected` con valor no literal)

## Tests por paquete (`pnpm --filter <name> test`)

| Paquete | Pasan | Fallan | Skip | Nota |
|---|---:|---:|---:|---|
| @immune/security | 3 | 0 | 0 | |
| @immune/policy-schema | 0 | 0 | 0 | sin archivos de test |
| @immune/policy-engine | 9 | 0 | 0 | |
| @immune/shared-types | 0 | 0 | 0 | sin archivos de test |
| @immune/telemetry | 5 | 0 | 0 | |
| @immune/instrumentation | 3 | 0 | 0 | |
| @immune/enforcer-sdk | 5 | 0 | 0 | |
| @immune/node (node-agent) | 13 | 0 | 0 | corre `tsup` antes |
| @immune/behavioral-engine | 23 | 0 | 0 | |
| @immune/verification | 7 | 0 | 0 | |
| @immune/vulnerability-intelligence | 30 | 0 | 0 | incluye un test titulado "live OSV querybatch"; no inspeccioné si pega a la red real |
| @immune/application-inventory | 7 | 0 | 0 | |
| @immune/ai | 8 | 0 | 0 | sin llamadas reales a la API de Anthropic (adapter inyectado) |
| @immune/enforcer-cloudflare | 2 | 0 | 0 | contra HTTP falso, nunca contacta Cloudflare |
| @immune/enforcer-vercel | 2 | 0 | 0 | contra HTTP falso, nunca contacta Vercel |
| @immune/incident-engine | 277 | 0 | 0 | mayoría generados por tabla de transiciones |
| @immune/integration-sdk | 2 | 0 | 0 | |
| @immune/integration-slack | 19 | 0 | 0 | |
| @immune/integration-github | 10 | 0 | 0 | adapter local |
| @immune/db | 0 | 0 | 0 | sin archivos de test |
| @immune/appclone | 17 | 0 | 0 | Docker real, 29 s |
| @immune/control-plane | 17 | 0 | 0 | Postgres real (base scratch), 2 archivos |
| @immune/worker | 2 | 0 | 0 | **1ª corrida: 1 falló por timeout de 30 s** en "runs every scheduled job…" (corría en paralelo con otras suites y el job `advisory-ingest` usa fuentes osv/kev/epss). Re-run aislado: 2/2 en ~5,6 s |
| @immune/mcp-server | 22 | 0 | 0 | contra un control plane falso en proceso |
| @immune/dashboard | 0 | 0 | 0 | sin tests de vitest; el smoke de Playwright (`test:smoke`) no se corrió |
| @immune/demo-app | 0 | 0 | 0 | sin archivos de test |
| @immune/example-express / example-fastify | 0 | 0 | 0 | sin archivos de test |
| @immune/behavioral (tests/behavioral) | 2 | 0 | 0 | |
| @immune/performance | 0 | 0 | 0 | sin tests; es un benchmark (`bench`) |
| @immune/tests-security | 11 | 2 | 1 | ver abajo (resultado del re-run) |

Total suites aisladas (sin e2e/security): **485 pasan, 0 fallan** tras el re-run de worker.

### tests/security (contra el stack compartido)

1ª corrida: 8 pasan / 5 fallan / 1 skip. Las 5 fallas devolvieron status `0` (conexión rechazada): el control plane estaba siendo reiniciado por otro agente en ese momento. Re-run al final: **11 pasan / 2 fallan / 1 skip**.

- FALLA `an agent key cannot use user routes and an MCP token cannot deploy a policy` → `expected [401, 403] to include 404`. El control plane responde 404; el test de `apps/control-plane` espera 404 para el mismo caso y CLAUDE.md pide 404. Es una contradicción entre el test de seguridad y la implementación, no un bypass.
- FALLA `the demo app and agent bound request bodies` → `expected 403 to be 413`. El request fue bloqueado (403) antes de llegar al límite de tamaño. Depende del estado del stack compartido (había políticas activas, entre ellas las que dejó mi corrida de Demo A minutos antes). Causa exacta: no verificado.
- SKIP `restoration is refused without the checklist and without the scope` → "no active quarantine; run tests/e2e/demo-c first".

### tests/e2e (contra el stack compartido, estado acumulado, sin re-seed)

No corrí `pnpm --filter @immune/tests-e2e test` completo porque Demo C reinicia el proceso compartido de :4202. Corrí A y B por archivo. Estas corridas **escriben** en el control plane compartido (advisory, políticas, bundle nuevo).

**Demo A — `vitest run demo-a.test.ts`: 8 pasan / 2 fallan**

| Paso | Resultado |
|---|---|
| 1 advisory replayed ingerido | pasa |
| 2 componente afectado desde inventario runtime | pasa |
| 3 exposición evaluada | pasa |
| 4 política generada desde la tabla de mitigaciones | pasa |
| 5 la política pasa validación | pasa |
| 6 protección desplegada y activa en el agente | **falla: timeout de 5000 ms** (el helper espera hasta 120 s al ack; el test no declara timeout propio) |
| 7 test de seguridad bloqueado en :4202 y reproduce en :4201 | pasa |
| 8 funcionalidad legítima sigue andando | pasa |
| 9 existen incidente y exposure | pasa |
| 10 remediation context nombra el upgrade | **falla: `expected '[]' to contain 'lodash'`** |

**Demo B — `vitest run demo-b.test.ts`: 4 pasan / 5 fallan**

| Paso | Resultado |
|---|---|
| 1 logs históricos ingeridos con quality report | **falla: `expected 413 to be 201`** (el import fue rechazado por tamaño) |
| 2 workflows descubiertos | pasa (con eventos ya presentes en la base) |
| 3 baseline por rol construido y promovido | **falla: 400** |
| 4 reglas conductuales recomendadas | **falla** (cascada) |
| 5 el cliente aprueba la regla | **falla** (cascada) |
| 6 shadow sin intervenir tráfico normal | pasa |
| 7+8 sesión anómala detectada e intervención autorizada | **falla: `enforce failed: 404 policy not found`** (cascada) |
| 9 Slack notificado (outbox local) | pasa |
| 10 existe incidente estructurado | pasa |

**Demo C — no corrido.** `tests/e2e/demo-c.test.ts` llama `restartProtected()` (mata y relanza :4202) en `beforeAll` y en el paso 9. El archivo estaba siendo editado por otro agente. Los 11 pasos no tienen marcadores `skip` estáticos en la versión actual; sólo se saltean en runtime si falta una dependencia. Estado real de cada paso: no verificado.

## Qué no se corrió

- Smoke de Playwright del dashboard.
- Benchmark de performance y evaluación conductual (`bench`, `evaluate`): ver BENCHMARKS.md.
- `packages/enforcer-vercel/scripts/live-verify.ts` (modifica un firewall real de Vercel).
- Ningún test contra Slack, GitHub, Cloudflare o Anthropic reales.
