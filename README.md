# Fence

Seguridad de aplicaciones adaptativa: un control plane que ingiere advisories y comportamiento, propone políticas, las pasa por validación + aprobación y las distribuye firmadas a un agente Node in-process. Hay adapters para firewalls externos (Vercel, Cloudflare) que todavía no están conectados al control plane.

Estado real, sin marketing: [PRODUCT_STATUS.md](PRODUCT_STATUS.md) · tests: [TEST_REPORT.md](TEST_REPORT.md) · gaps: [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) · números: [BENCHMARKS.md](BENCHMARKS.md). Spec: `docs/SPEC.md`. Contratos: `docs/architecture/CONTRACTS.md`. API: `docs/architecture/API.md`.

## Requisitos

Node >= 20.11 (desarrollo en 22), pnpm 10, Docker.

## Levantar todo en local

Los comandos salen de `package.json`, `scripts/dev.sh` y los README de cada app. En la revisión del 2026-12-13 el stack ya estaba corriendo (levantado por otro agente); verifiqué que responde, no lo arranqué desde cero.

```bash
pnpm install

# Terminal 1: Postgres :55480 + Redis :56380, migraciones, seed, control plane :4100 y worker.
# El seed escribe .env.generated (tenant, app, API key del agente, tokens).
./scripts/dev.sh                 # flags: --no-worker, --no-seed (conserva los tokens existentes)

# Terminal 2: MCP por HTTP en :4300
pnpm --filter @fence/mcp-server start

# Terminal 3: Ledgerly, la app demo. :4201 sin Fence, :4202 con el agente precargado.
# Arrancarla después del control plane para que el agente se registre.
pnpm --filter @fence/demo-app start

# Terminal 4: dashboard en :4000 (sin login: usa el token owner del seed, no exponer)
pnpm --filter @fence/dashboard dev
```

Paso a paso equivalente a `dev.sh`: `pnpm infra:up` · `pnpm migrate` · `pnpm seed` · `pnpm --filter @fence/control-plane start` · `pnpm --filter @fence/worker start`.

Chequeos rápidos:

```bash
curl localhost:4100/healthz
curl localhost:4212/__demo/status     # fence.agent.registered debe ser true
```

Variables opcionales (`.env`, ver `.env.example`): `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_CHANNEL` (sin token, Slack va a un outbox local: `GET /v1/integrations/slack/local-outbox`), `ANTHROPIC_API_KEY` (sin key se usa el adapter determinístico local).

## Verificar

```bash
pnpm typecheck                         # pasa
pnpm lint                              # pasa
pnpm --filter @fence/<paquete> test   # por paquete; control-plane y worker usan Postgres/Redis reales
```

## Qué probamos y por qué conviene

Verificación de producto (`./demo.sh`): el mismo ataque contra dos instancias idénticas de Ledgerly, una sin Fence (:4201) y otra con el agente (:4202). La regla pasa por el ciclo completo del control plane (validar, aprobar, enforce) y llega al agente como bundle firmado.

| Request | Sin Fence | Con Fence |
|---|---|---|
| `PUT /settings` con `constructor.prototype` (prototype pollution, GHSA-jf85-cpcp-j695 sobre lodash 4.17.11) | 200, proceso contaminado | 403, proceso intacto |
| `PUT /settings` legítimo | 200 | 200 |

Costo en el request: evaluar las reglas en el agente tomó p50 4 µs y p99 175 µs en esa corrida (`GET :4212/__demo/status`).

Otros casos cubiertos con tests de regresión:

- Evasión de reglas de ruta con segmentos `..` codificados: con un deny en `/admin/*`, `/admin/users/%2e%2e/%2e%2e/public` responde 403 (`packages/node-agent/test/runtime.test.ts`).
- Agente dentro de un proceso con `Object.prototype` contaminado: sigue verificando y aplicando bundles nuevos (`packages/security/test/bundle.test.ts`). Antes los rechazaba todos y la app quedaba sin protección justo después del ataque.
- Detección de CVEs del runtime (Node EOL, rangos de OSV/NVD) y mitigaciones revisadas por plataforma (`packages/vulnerability-intelligence/test`).
- Flujo de Slack: aprobar, simular 48 h en shadow con reporte de matches, rechazar con motivo, firmas inválidas y usuarios no autorizados (`apps/control-plane/test/slack-rules.test.ts`).

`pnpm test` corre 1.195 tests contra Postgres y Redis reales, todos en verde.

## Demos (SPEC §31)

Necesitan el stack completo de arriba. El estado del control plane se acumula entre corridas: para una corrida limpia, re-seed (`pnpm seed`) y reiniciar control plane y demo app.

```bash
# Sólo para Demo C paso 8 (verificación en sandbox):
pnpm --filter @fence/demo-app docker:build
pnpm --filter @fence/appclone build:harness

pnpm --filter @fence/tests-e2e exec vitest run demo-a.test.ts   # CVE → protección
pnpm --filter @fence/tests-e2e exec vitest run demo-b.test.ts   # comportamiento autenticado sospechoso
pnpm --filter @fence/tests-e2e exec vitest run demo-c.test.ts   # cuarentena de endpoint y recuperación
pnpm --filter @fence/tests-security test                        # tests de seguridad SPEC §32
```

Resultado en la última revisión: Demo A 8/10, Demo B 4/9, Demo C sin correr (mata y relanza el proceso de :4202, no usar sobre un stack que comparte otra persona). Detalle por paso en TEST_REPORT.md.

Demo visual: `http://localhost:4000/demo` (split protegido / no protegido de Ledgerly).

## Enforcer de Vercel en vivo

Modifica el firewall de un proyecto real. Usar un proyecto de prueba dedicado (`examples/vercel-edge-target`). No lo corrí en esta revisión; el comando sale de las variables que exige el script.

```bash
VERCEL_TOKEN=… VERCEL_PROJECT_ID=… VERCEL_TEAM_ID=… VERCEL_TEST_URL=https://<deploy> \
  pnpm --filter @fence/enforcer-vercel exec tsx scripts/live-verify.ts
```

Crea una cuarentena de `GET /api/invoices/export`, espera el 403, prueba bypasses, reconcilia, hace rollback y espera el 200.

## Benchmarks

```bash
pnpm --filter @fence/performance bench      # regenera tests/performance/RESULTS.md
pnpm --filter @fence/behavioral evaluate    # regenera tests/behavioral/RESULTS.md
```

## Estructura

- `apps/` — `control-plane` (Fastify), `worker` (BullMQ), `dashboard` (Next.js), `mcp-server`, `demo-app` (Ledgerly)
- `packages/` — `node-agent` (`@fence/node`), `policy-schema`, `policy-engine`, `security`, `behavioral-engine`, `verification`, `vulnerability-intelligence`, `incident-engine`, `enforcer-sdk`, `enforcer-vercel`, `enforcer-cloudflare`, `appclone`, `ai`, integraciones
- `tests/` — `e2e`, `security`, `behavioral`, `performance`
- `infrastructure/migrations` — SQL de Drizzle
