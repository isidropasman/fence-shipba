# Estado real del producto

Revisión del 2026-12-13 sobre `b86236f` + working tree sucio (otros agentes editando). Clasificación basada en código y en tests corridos por mí, no en los docs. Números y fallas: TEST_REPORT.md. Gaps: KNOWN_LIMITATIONS.md.

Categorías: **LIVE** = corrió contra un servicio externo real · **E2E LOCAL** = corrió por el stack local real cruzando procesos · **UNIT** = aislado o contra un fake · **SIN TEST** = implementado sin test · **PARCIAL** · **FALTA**.

## Capacidades

| Capacidad | Estado | Evidencia |
|---|---|---|
| Agente: preload CJS (`--require @immune/node/register`) | E2E LOCAL | `apps/demo-app/src/launch.ts:53`; :4202 vivo reporta `agent.registered: true`, bundle rev. 15; Demo A paso 7 pasa |
| Agente: import ESM (`--import`) | UNIT | usado por `tests/performance/src/index.ts:119` y `examples/*/package.json`; no corrido por mí en e2e |
| Agente: `initialize()` / middleware explícito | UNIT | `packages/node-agent/test/runtime.test.ts` (13 pasan) |
| Telemetría + descubrimiento de endpoints | E2E LOCAL | `control-plane.test.ts` "stores events and endpoints"; `tests/security` "no Authorization, Cookie or password value reaches the control plane" pasa contra el stack vivo |
| Inventario desde el proceso | E2E LOCAL | Demo A paso 2 pasa |
| Import de lockfile/SBOM | PARCIAL | ruta `POST /v1/inventory/import` (`routes/apps.ts:252`) sólo package-lock/cyclonedx/dependencies; `@immune/application-inventory` (pnpm, yarn) testeado pero no conectado |
| Bundles firmados, distribución y acks | E2E LOCAL | `control-plane.test.ts` "serves a signed bundle…"; agente vivo en rev. 15. Demo A paso 6 (espera del ack) dio timeout a 5 s |
| Last-known-good y rotación de claves | UNIT | `packages/security/test/bundle.test.ts`, `node-agent/test/runtime.test.ts`, `control-plane.test.ts` "rotates signing keys…" |
| Motor de políticas local + hooks | E2E LOCAL (request) / UNIT (identity, operation) | `policy-engine/test/engine.test.ts` (9); hook request probado en Demo A 7; identity/operation no llegaron a probarse e2e (Demo B 7+8 falla) |
| Cuarentena de endpoint + gate de restauración | UNIT | `control-plane.test.ts` "is QUARANTINED only after live agents report… restores only with all six items" (Postgres real, en proceso); Demo C no corrido |
| Advisories: OSV | UNIT | `vulnerability-intelligence` test "live OSV querybatch…" pasa; no verifiqué si usa red real. En schedule del worker |
| Advisories: KEV, EPSS | UNIT | sobres grabados; en schedule del worker (`apps/worker/src/index.ts:7`) |
| Advisories: GHSA, NVD | UNIT | sobres grabados; no agendados |
| Advisories: fixture (replay) | E2E LOCAL | Demo A paso 1 pasa |
| Matching de inventario y exposición | E2E LOCAL | Demo A pasos 2 y 3 pasan |
| Propuesta de mitigación | E2E LOCAL | Demo A pasos 4 y 5 pasan (tabla curada, no LLM) |
| Ingesta de logs JSON / NDJSON / CSV / OTLP | UNIT | `behavioral-engine/test/ingestion.test.ts`; vía HTTP Demo B paso 1 **falla con 413** |
| Conectores Datadog / log drains | FALTA | sin código (sólo SPEC) |
| Descubrimiento de workflows | E2E LOCAL | Demo B paso 2 pasa (con eventos preexistentes) |
| Baselines, promoción, drift | UNIT | `behavioral-engine/test/model.test.ts`; Demo B paso 3 **falla (400)** |
| Riesgo de sesión | UNIT | `model.test.ts`, `runtime.test.ts` "feeds the runtime scorer…" |
| Propuestas conductuales | UNIT | `model.test.ts` "produces evidence-backed… proposals"; Demo B paso 4 falla |
| Backtest y shadow | UNIT (backtest) / E2E LOCAL (shadow) | `verification/test/*` (7); Demo B paso 6 pasa |
| Ciclo de vida de políticas + aprobaciones | E2E LOCAL | `control-plane.test.ts` (DRAFT→…→REVOKED, replay de aprobación); `tests/security` "cannot be enforced without a bound approval" pasa en vivo; Demo A paso 5 |
| Matriz de autoridad | UNIT | `control-plane.test.ts` "defaults to ask-first, forbids on never, blast-radius limits" |
| Incidentes, dedup, timeline | E2E LOCAL | `incident-engine` (277); Demo A paso 9 y Demo B paso 10 pasan |
| Slack: outbox local | E2E LOCAL | Demo B paso 9 pasa |
| Slack: API real | SIN TEST | `adapters/slack.ts` hace fetch a `chat.postMessage`; nunca corrido contra Slack |
| Slack: interacciones (botones) | PARCIAL | parsing y firma testeados en `integration-slack` (19), paquete que el control plane no importa; ruta `server.ts:191` sin test encontrado |
| MCP: 13 tools por HTTP | UNIT | `apps/mcp-server/test/mcp.test.ts` (22) contra control plane falso; :4300 vivo no ejercitado |
| MCP: stdio | SIN TEST | `apps/mcp-server/src/stdio.ts` |
| GitHub | UNIT | adapter local (10 tests); no conectado a nada; sin API real |
| IA: proveedor Anthropic | UNIT | `packages/ai/test/roles.test.ts` "injected adapter, no live API calls" |
| IA: fallback determinístico + traducción de excepciones | UNIT | conectado en `routes/policies.ts:69`; sin e2e |
| WAF externo: Vercel | LIVE | `scripts/live-verify.ts` + commit `266615b` (cuarentena y restore en un Vercel Firewall real). No lo repetí; no hay log guardado. Sólo path+método |
| WAF externo: Cloudflare | UNIT | `enforcer-cloudflare/test/http-adapter.test.ts` contra HTTP falso |
| Control plane → enforcers externos | FALTA | ningún import en `apps/*` |
| Reglas por IP | PARCIAL | `request.ip` existe en el catálogo (sólo agente local); los enforcers de borde no lo traducen |
| Reglas por país / geo / ASN | FALTA | no está en el catálogo (`policy-schema/src/index.ts:80-107`) |
| Reglas por user-agent | PARCIAL | expresable como `request.headers.user-agent` en el agente; no en el borde |
| Sandbox AppClone | E2E LOCAL | 17 tests con Docker real + `tests/security` "sandboxed container cannot reach…" pasa. No orquestado por el worker |
| Dashboard | E2E LOCAL (sólo render) | 11 rutas estáticas → 200 contra el control plane vivo; interacciones, rutas dinámicas y Playwright sin correr |
| Demo split-screen (`/demo`) | SIN TEST | renderiza (200); `demo-console.tsx` no ejercitado |
| Demo A (10 pasos) | E2E LOCAL, 8/10 | fallan 6 (timeout) y 10 (remediation vacío) |
| Demo B (10 pasos, 9 tests) | PARCIAL, 4/9 | pasan 2, 6, 9, 10; fallan 1, 3, 4, 5, 7+8 |
| Demo C (11 pasos) | no verificado | no corrido: reinicia :4202 compartido |

## Qué falta

Ordenado por importancia para la dirección nueva: Immune como intermediario sobre el firewall que el cliente ya tiene. Las horas son estimaciones gruesas de un dev con agentes, no compromisos.

### 1. Que aprobar una regla la cree en el firewall del cliente — **FALTA el cableado** (8–12 h)
Es el corazón de la dirección y hoy no existe en producto. **Existe:** `VercelEnforcer` y `CloudflareEnforcer` con `validatePolicy / deployPolicy / reconcile / rollbackPolicy`, Vercel probado en vivo. **Falta:** que el control plane los use. Credenciales de firewall por tenant (tabla `integrations` ya existe), elegir target por política (agente vs. borde), llamar `deployPolicy` al pasar a ENFORCING y `rollbackPolicy` al revocar/restaurar, estado de sync y reconciliación periódica en el worker, mostrarlo en el dashboard.

### 2. Reglas de negocio en el borde: país, IP, ASN, user-agent, rate limit — **FALTA** (10–14 h)
Es el diferenciador declarado ("app argentina con tráfico chino → regla por país") y no se puede expresar. **Existe:** `request.ip` y headers en el catálogo, sólo para el agente. **Falta:** campos `request.country` / `request.asn` en `policy-schema`, traducción en ambos enforcers (Vercel `geo_country`/`ip_address`/`user_agent`; Cloudflare `ip.src.country`/`ip.src`/`http.user_agent`), acciones challenge y rate-limit además de deny, y volver a verificar en vivo.

### 3. Entrada de logs y observabilidad del cliente — **FALTA** (12–18 h)
**Existe:** parsers JSON/NDJSON/CSV/OTLP y un import manual que hoy falla con 413 en el demo. **Falta:** endpoint de log drain (Vercel Log Drains, Cloudflare Logpush) con verificación de firma e ingesta continua, conector Datadog (Logs API, pull por cursor), mapeo de esos formatos a `BehavioralEvent` incluyendo IP y país, y arreglar el límite de tamaño. Sin esto el producto depende del agente in-process, que es lo opuesto a zero-config.

### 4. Detector de patrones de tráfico → propuesta de regla de borde — **FALTA** (10–14 h)
**Existe:** baseline por rol/workflow y `proposePolicies`, pensados para comportamiento autenticado dentro de la app. **Parcial:** el flujo e2e vía control plane falla (Demo B). **Falta:** baselines por origen (país, ASN, IP, UA, ruta), detección de desvío ("tráfico desde un país nunca visto", pico por IP) y generación de propuestas en los campos del punto 2. Encaja con "proponer a medida que se detectan patrones", que es el modo que ya tiene el lifecycle (DRAFT → aprobación).

### 5. El demo de tres paneles — **FALTA** (8–12 h, después de 1–4)
**Existe:** `/demo` con split protegido/no protegido, target sintético en Vercel (`examples/vercel-edge-target`), SSE de eventos (`/v1/events/stream`). **Falta:** generador de tráfico normal + tráfico inusual contra el target desplegado, panel con logs en vivo, y que la regla aparezca en el dashboard real de Vercel. Depende de 1 (cableado), 2 (regla por país/IP) y como mínimo un drain de 3.

### 6. CVE → apagar endpoint vulnerable en el firewall — **PARCIAL** (4–6 h, después de 1)
**Existe:** ingesta, matching, exposición y propuesta de mitigación (Demo A 1–5 pasan); cuarentena path+método en Vercel en vivo. **Falta:** unir las dos mitades (hoy la cuarentena sólo llega al agente), agendar GHSA/NVD, arreglar el remediation context vacío (Demo A paso 10) y verificar Demo C.

### 7. Zero-config / add-on de marketplace — **FALTA** (20–30 h + revisión del marketplace)
**Existe:** seed local y token owner; nada de onboarding externo. **Falta:** integración OAuth de Vercel (Integration/Marketplace) que entregue token + project id y configure el log drain sola, equivalente en Cloudflare, signup/login multi-tenant real (el dashboard no tiene auth), billing. Inventario sin repo: hoy sale del agente o de un lockfile subido a mano.

### 8. Akamai — **FALTA** (10–15 h)
No hay nada. La interfaz `SecurityEnforcer` (`packages/enforcer-sdk`) es el molde; requiere cuenta y EdgeGrid para verificar.

### 9. Acceso opcional al repo y parches — **PARCIAL** (10–14 h)
**Existe:** adapter local de GitHub (issues, draft PR, lectura de manifests) con permisos mínimos; AppClone verifica un build en Docker. **Falta:** GitHub App real, conectarlo al control plane, que el worker ejecute verificaciones (hoy sólo las corre un script de test).

### 10. Deuda que afecta la confianza en lo anterior (4–6 h)
Demo B roto (413 y cascada), Demo A pasos 6 y 10, Demo C sin verificar, lint con 5 errores, test de seguridad que contradice al control plane (401/403 vs 404), Slack real e interacciones sin probar, READMEs de enforcers desactualizados.

### Lo que sobra respecto de la dirección
El agente in-process, los hooks identity/operation, el riesgo de sesión y el baseline por rol son la mayor parte del código y de los tests, y la dirección nueva los vuelve opcionales ("precisión extra"), igual que el acceso al repo. No hay que borrarlos, pero no son el camino crítico del demo.
