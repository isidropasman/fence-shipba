# Limitaciones conocidas

Verificadas el 2026-12-13 sobre `b86236f` + working tree sucio. Cada punto cita el archivo o comando que lo respalda. Detalle de corridas en TEST_REPORT.md.

## Enforcement externo (firewall del cliente)

- **El control plane no llama a ningún enforcer externo.** `apps/control-plane/package.json` y `apps/worker/package.json` no dependen de `@immune/enforcer-vercel` ni `@immune/enforcer-cloudflare`; ningún archivo de `apps/*/src` los importa (la única mención es `apps/dashboard/src/lib/integration-catalog.ts`). Aprobar una política sólo corta un bundle para el agente in-process.
- Los enforcers de Vercel y Cloudflare sólo traducen **path + método, deny/quarantine permanente** (`packages/enforcer-vercel/src/index.ts:112-144`, `packages/enforcer-cloudflare/src/index.ts:69-107`). Cualquier otra condición se rechaza como `unsupported`. No hay reglas por IP, país, ASN, user-agent ni rate limit en el borde.
- Vercel: verificado en vivo por un agente de build (commit `266615b`, `packages/enforcer-vercel/scripts/live-verify.ts`); no hay log guardado de esa corrida y no la repetí. Cloudflare: sólo contra un HTTP falso. Akamai: no existe.
- No hay credenciales de firewall por tenant ni flujo de conexión: `.env.example` no tiene variables de Vercel/Cloudflare.
- Los README de ambos enforcers dicen que sólo soportan `request.method equals` con scope vacío; el código ya soporta path+método. Docs desactualizadas.

## Catálogo de campos

- `packages/policy-schema/src/index.ts:80-107`: existe `request.ip` y `request.headers.<nombre>` (user-agent se puede expresar como header). **No existen** país, geo, ASN ni reputación de IP. No hay enriquecimiento GeoIP en ningún paquete.

## Ingesta de logs y observabilidad

- **No hay conectores.** Ni Datadog, ni log drains (Vercel/Cloudflare Logpush), ni webhooks de ingesta continua: `grep -ri "datadog|log drain"` sólo encuentra `docs/SPEC.md`. La única entrada es `POST /v1/behavior/import` (subida manual, máx. 8 MB de string / 100.000 eventos, `apps/control-plane/src/routes/intel.ts:97-99`) y la telemetría del agente.
- Demo B paso 1 falló hoy con **413** al importar el fixture de logs por HTTP; pasos 3, 4, 5 y 7+8 fallaron en cascada. El pipeline conductual completo vía control plane no está verificado end-to-end.
- Los parsers JSON/NDJSON/CSV/OTLP están probados sólo como funciones puras (`packages/behavioral-engine/test/ingestion.test.ts`).

## Inteligencia de vulnerabilidades

- GHSA, NVD, KEV y EPSS: probados contra sobres grabados. El worker agenda sólo `osv`, `kev`, `epss` (`apps/worker/src/index.ts:7`); GHSA y NVD no están en ningún schedule.
- Demo A usa la fuente `fixture` (advisory marcado `replayed: true`), no un feed en vivo.
- Demo A paso 10: el remediation context devolvió `[]` en vez de nombrar el upgrade de `lodash`.
- Demo A paso 6: timeout de 5 s esperando el ack del agente (el bloqueo del paso 7 sí ocurrió).

## Paquetes construidos pero no conectados

- `@immune/integration-slack` (Block Kit, verificación de firma, `WebApiSlackClient`): **no lo importa el control plane**, que tiene su propio adapter (`apps/control-plane/src/adapters/slack.ts`). El envío real a `chat.postMessage` nunca se ejecutó contra Slack. La ruta `/v1/integrations/slack/interactions` (`server.ts:191`) no tiene test que yo haya encontrado: no verificado.
- `@immune/integration-github`: sólo adapter local con tests; nadie lo importa. No hay GitHub App real ni OAuth.
- `@immune/application-inventory` (pnpm, yarn, CycloneDX): nadie lo importa. `POST /v1/inventory/import` acepta sólo `package-lock`, `cyclonedx`, `dependencies` con un parser propio (`apps/control-plane/src/routes/apps.ts:252`). pnpm-lock y yarn.lock no entran por API.
- `@immune/appclone`: corre bien con Docker real (17 tests), pero el worker no ejecuta jobs de verificación. Lo único que lo dispara es `tests/e2e/run-verification.ts`. En producto, una verificación pedida queda en cola hasta el timeout.
- `@immune/ai`: el control plane sólo usa `translateExceptionToProposal` (`adapters/engines.ts:197`). Los demás roles (threat research, síntesis, investigación de incidentes) no están conectados. `AnthropicProvider` nunca se probó contra la API real.

## MCP

- Los 13 tools están probados contra un control plane falso. El servidor vivo en :4300 no fue ejercitado por mí; Demo C pasos 6 y 8 (que lo usan) no se corrieron.
- Transporte stdio (`apps/mcp-server/src/stdio.ts`): existe, sin test.

## Agente

- Sólo Node.js. No hay agente para edge runtimes, Python, etc.
- Preload CJS: verificado en el proceso vivo de :4202. Preload ESM y `initialize()` explícito: sólo en el benchmark/tests unitarios, no en el stack e2e.
- Overhead declarado por los agentes de build: −32 % de throughput en el escenario sintético (BENCHMARKS.md).

## Demos y dashboard

- Demo C (cuarentena y recuperación): no verificado en esta revisión (reinicia procesos compartidos).
- Dashboard: las 11 rutas estáticas respondieron 200 contra el control plane vivo; no probé interacciones, rutas dinámicas ni el smoke de Playwright. Sin login propio: actúa con el token owner del seed, no exponer :4000.
- El `/demo` actual es un split protegido/no protegido de Ledgerly. **No es** el demo de tres paneles (browser, dashboard del firewall, terminal con logs).
- El estado del control plane se acumula entre corridas; los e2e no son reproducibles sin re-seed.

## Calidad

- `pnpm lint` falla con 5 errores (TEST_REPORT.md).
- `tests/security` tiene un test que espera 401/403 donde el control plane (y su propio test) responden 404.
- Sin CI. Sin README en la mayoría de los paquetes. `ARCHITECTURE.md`, `ACCEPTANCE_CRITERIA.md` e `IMPLEMENTATION_PLAN.md` fueron escritos temprano y no se contrastaron con el código.
