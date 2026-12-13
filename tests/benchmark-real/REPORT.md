# Benchmark real: protección genérica vs. reglas de Immune

Corrida del 2026-12-13T19:08:56.899Z. Aplicación: OWASP Juice Shop v17 (bkimminich/juice-shop:v17.1.1). Semilla 20261213, tope de 120 req/s.
Todos los números salen de esta corrida; nada está estimado. Generado por `pnpm --filter @immune/benchmark-real bench`.

- **Antes**: el borde de laboratorio con el set genérico de `src/generic-rules.ts` (aproximación local, no un WAF comercial).
- **Después**: el mismo set genérico más las reglas que Immune deriva de los logs (allowlist de endpoints aprendida, bans por IP, bloqueos por red o user agent). En esta corrida se aplican solas; en el producto cada una es una propuesta que pasa por aprobación humana.

## Resumen

| Métrica | Antes | Después |
|---|---:|---:|
| Requests de ataque | 823 | 823 |
| Ataques bloqueados (recall) | 240/823 (29.2%) | 706/823 (85.8%) |
| Ataques que llegaron a la app | 583 | 117 |
| Ataques exitosos / verificables | 45/402 | 18/402 |
| Requests legítimos | 2280 | 2280 |
| Legítimos bloqueados (falsos positivos) | 0/2280 (0.0%) | 6/2280 (0.3%) |
| Precisión del bloqueo | 100.0% | 99.2% |
| Primer ataque → primera regla reactiva | no aplica (reglas fijas) | 753 ms |
| Errores de transporte | 0 | 0 |

## Por categoría de ataque

| Categoría | Bloqueados antes | Bloqueados después | Exitosos antes | Exitosos después |
|---|---:|---:|---:|---:|
| admin-access | 0/45 (0.0%) | 45/45 (100.0%) | 6/6 | 0/6 |
| broken-authorization | 0/27 (0.0%) | 0/27 (0.0%) | 9/9 | 9/9 |
| business-logic | 0/18 (0.0%) | 0/18 (0.0%) | 6/6 | 6/6 |
| login-bruteforce | 0/302 (0.0%) | 241/302 (79.8%) | 2/302 | 0/302 |
| method-abuse | 0/30 (0.0%) | 30/30 (100.0%) | 3/18 | 0/18 |
| route-enumeration | 120/240 (50.0%) | 240/240 (100.0%) | no medido | no medido |
| sqli-login | 21/24 (87.5%) | 21/24 (87.5%) | 3/24 | 3/24 |
| sqli-search | 21/27 (77.8%) | 21/27 (77.8%) | 0/9 | 0/9 |
| traversal-and-files | 64/88 (72.7%) | 88/88 (100.0%) | 16/28 | 0/28 |
| xss-reflected | 14/22 (63.6%) | 20/22 (90.9%) | no medido | no medido |

"Exitosos" cuenta sólo los requests donde la respuesta permite verificarlo (token devuelto, dato ajeno en la respuesta, archivo servido). Un request bloqueado cuenta como verificable y no exitoso.

## Qué regla bloqueó qué (después)

| Regla | Ataque | Legítimo |
|---|---:|---:|
| `immune.ip-ban` | 502 | 0 |
| `immune.route-allowlist` | 77 | 6 |
| `generic.sql-injection` | 39 | 0 |
| `generic.sensitive-file` | 25 | 0 |
| `generic.scanner-user-agent` | 23 | 0 |
| `immune.cidr:10.66.3.0/24` | 15 | 0 |
| `generic.xss` | 14 | 0 |
| `immune.cidr:10.66.5.0/24` | 10 | 0 |
| `generic.path-traversal` | 1 | 0 |

## Falsos positivos (después)

| Regla | Request | Veces |
|---|---|---:|
| `immune.route-allowlist` | `GET /api/Deliverys` | 3 |
| `immune.route-allowlist` | `GET /api/Feedbacks/` | 2 |
| `immune.route-allowlist` | `GET /rest/track-order/9951-abc` | 1 |

## Reglas que generó Immune

Aprendizaje: 2254 requests legítimos (0 descartados por bloqueados en el borde, 0 por firma) → 27 endpoints conocidos.

| Tipo | Cantidad |
|---|---:|
| route-allowlist | 1 |
| ip-ban | 21 |
| cidr-deny | 2 |

Propuestas del detector de `@immune/log-drain` que no se aplicaron: 9.
- user-agent `mozilla` (error-concentration, sugerido: log): the lab edge only denies; "log" is left as a proposal.
- user-agent `edg` (error-concentration, sugerido: log): the lab edge only denies; "log" is left as a proposal.
- user-agent `firefox` (error-concentration, sugerido: log): the lab edge only denies; "log" is left as a proposal.
- cidr `10.66.4.0/24` (new-origin, sugerido: challenge): the lab edge only denies; "challenge" is left as a proposal.
- user-agent `chrome` (error-concentration, sugerido: log): the lab edge only denies; "log" is left as a proposal.
- cidr `10.20.11.0/24` (share-spike, sugerido: challenge): the lab edge only denies; "challenge" is left as a proposal.
- cidr `10.20.14.0/24` (share-spike, sugerido: challenge): the lab edge only denies; "challenge" is left as a proposal.
- cidr `10.20.26.0/24` (share-spike, sugerido: challenge): the lab edge only denies; "challenge" is left as a proposal.
- cidr `10.20.21.0/24` (share-spike, sugerido: challenge): the lab edge only denies; "challenge" is left as a proposal.

## Funnel de clasificación

### Después (perfil aprendido aprobado como completo, clasificando el log en vivo)

| Piso | Resultado | Requests | Ataque | Legítimo |
|---|---|---:|---:|---:|
| 1 | block (ip-banned) | 515 | 515 | 0 |
| 1 | block (static-signature) | 113 | 113 | 0 |
| 2 | allow (expected) | 2389 | 115 | 2274 |
| 2 | block (unexpected-method) | 32 | 30 | 2 |
| 2 | block (unknown-endpoint) | 54 | 50 | 4 |

Total clasificado: 3103. Piso 1 bloqueó 628; piso 2 permitió 2389 y marcó 86; piso 3 mandó a revisión 0 (**0.0%**).

### Antes (mismo funnel, sólo observando)

| Piso | Resultado | Requests | Ataque | Legítimo |
|---|---|---:|---:|---:|
| 1 | block (ip-banned) | 400 | 400 | 0 |
| 1 | block (static-signature) | 113 | 113 | 0 |
| 2 | allow (expected) | 2392 | 118 | 2274 |
| 2 | block (unexpected-method) | 32 | 30 | 2 |
| 2 | block (unknown-endpoint) | 166 | 162 | 4 |

Total clasificado: 3103. Piso 1 bloqueó 513; piso 2 permitió 2392 y marcó 198; piso 3 mandó a revisión 0 (**0.0%**).

### Antes, con el perfil sin aprobar (cobertura parcial)

Lo que el perfil no conoce y no devuelve 404 no se bloquea: va a revisión. Es el modo sin auto-aprobación.

| Piso | Resultado | Requests | Ataque | Legítimo |
|---|---|---:|---:|---:|
| 1 | block (ip-banned) | 400 | 400 | 0 |
| 1 | block (static-signature) | 113 | 113 | 0 |
| 2 | allow (expected) | 2392 | 118 | 2274 |
| 2 | block (unexpected-method) | 32 | 30 | 2 |
| 3 | review (rare-route) | 166 | 162 | 4 |

Total clasificado: 3103. Piso 1 bloqueó 513; piso 2 permitió 2392 y marcó 32; piso 3 mandó a revisión 166 (**5.3%**).

## Limitaciones

- El brazo "antes" es un set chico de patrones fijos escrito para este benchmark. No es un WAF comercial ni el managed ruleset de Vercel o Cloudflare, que tienen muchas más reglas y señales; su resultado sería distinto.
- El borde es un proxy local de laboratorio (`src/edge.local-adapter.ts`). Las reglas derivadas no se tradujeron ni se aplicaron en un Vercel Firewall o Cloudflare reales; en particular la allowlist de endpoints no está verificada como expresable ahí.
- Las reglas se aplicaron sin aprobación humana. En el producto son propuestas; el tiempo hasta la primera regla sería el de la aprobación, no el medido acá.
- La IP de cliente es simulada (`x-sim-client-ip`): no hay NAT compartido ni usuarios legítimos en la misma red que un atacante, así que el costo real de un ban por IP o por red está subestimado.
- El tráfico legítimo es sintético: recorridos guionados por el perfil de tráfico, no usuarios reales. Las funciones poco usadas que quedaron fuera del perfil aprendido son la fuente de falsos positivos; con tráfico real la cola larga es más grande.
- El corpus de ataque es acotado y lo escribió el mismo equipo que las reglas. No incluye evasión deliberada del set genérico ni ataques lentos y distribuidos por debajo del umbral de ban.
- Autorización rota y lógica de negocio usan endpoints y métodos válidos con datos válidos: ninguna regla de borde las distingue. Sólo se frenan si la IP ya estaba baneada por otra cosa.
- El éxito de XSS reflejado no se verifica (haría falta un browser); se reporta sólo si el request fue bloqueado.
- Las ventanas del detector de `@immune/log-drain` se achicaron para una corrida de segundos (ver `BENCH_DETECTOR_CONFIG`); los umbrales de proporción son los de producción.
- Un log drain real de Vercel no trae query string normalizada por `parseVercelLogDrain`, ni content-type ni tamaño del request: las firmas sobre query y las reglas de forma del piso 3 acá usan campos que hoy sólo ve el proxy de laboratorio.
- El orden entre sesiones depende de tiempos de respuesta reales: el plan de requests es idéntico entre corridas, los conteos pueden variar en unas pocas unidades.
