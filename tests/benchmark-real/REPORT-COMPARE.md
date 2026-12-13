# Fence vs. WAF genérico, y mejora con el uso

Corrida del 2026-12-13T20:27:51.403Z. Aplicación: OWASP Juice Shop v17 (bkimminich/juice-shop:v17.1.1). Semilla 20261213, tope de 120 req/s.
Todos los números salen de esta corrida; nada está estimado. Generado por `pnpm --filter @immune/benchmark-real bench:compare`.

Tres brazos, la misma batería de requests (misma semilla), la aplicación recreada antes de cada uno:

- **WAF genérico (simulación local de un managed ruleset)**: firmas fijas de `src/managed-waf.local-adapter.ts`. Es una simulación local, no Cloudflare ni el OWASP CRS.
- **Fence día 0** (arranque en frío): las mismas firmas más el loop de Immune recién conectado. Sin perfil aprendido, sin baseline del detector, sin reglas previas.
- **Fence día N**: las mismas firmas, el perfil de la aplicación aprendido del tráfico legítimo previo (allowlist de endpoints), el loop reaccionando en vivo, y las reglas acumuladas listadas abajo.

En los brazos Fence las reglas se aplican solas; en el producto cada una es una propuesta con aprobación humana.

## Resumen

| Métrica | WAF genérico (sim.) | Fence día 0 | Fence día N |
|---|---:|---:|---:|
| Requests de ataque | 847 | 847 | 847 |
| Ataques bloqueados | 240/847 (28.3%) | 510/847 (60.2%) | 765/847 (90.3%) |
| Ataques que llegaron a la app | 607 | 337 | 82 |
| Ataques exitosos / verificables | 45/402 | 27/402 | 18/402 |
| Requests legítimos | 2280 | 2280 | 2280 |
| Legítimos bloqueados (falsos positivos) | 0/2280 (0.0%) | 0/2280 (0.0%) | 6/2280 (0.3%) |
| Precisión del bloqueo | 100.0% | 100.0% | 99.2% |
| Primer ataque → primera regla nueva | nunca (reglas fijas, no agrega ninguna) | 758 ms | 761 ms |
| Reglas agregadas durante la corrida | 0 | 13 | 27 |
| Errores de transporte | 0 | 0 | 0 |

## Por categoría de ataque (bloqueados)

| Categoría | WAF genérico (sim.) | Fence día 0 | Fence día N | Exitosos WAF | Exitosos día 0 | Exitosos día N |
|---|---:|---:|---:|---:|---:|---:|
| admin-access | 0/45 (0.0%) | 0/45 (0.0%) | 45/45 (100.0%) | 6/6 | 6/6 | 0/6 |
| broken-authorization | 0/27 (0.0%) | 0/27 (0.0%) | 0/27 (0.0%) | 9/9 | 9/9 | 9/9 |
| business-logic | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) | 6/6 | 6/6 | 6/6 |
| cve-2026-27979-next-resume | 0/24 (0.0%) | 0/24 (0.0%) | 24/24 (100.0%) | no medido | no medido | no medido |
| login-bruteforce | 0/302 (0.0%) | 246/302 (81.5%) | 276/302 (91.4%) | 2/302 | 0/302 | 0/302 |
| method-abuse | 0/30 (0.0%) | 0/30 (0.0%) | 30/30 (100.0%) | 3/18 | 3/18 | 0/18 |
| route-enumeration | 120/240 (50.0%) | 120/240 (50.0%) | 240/240 (100.0%) | no medido | no medido | no medido |
| sqli-login | 21/24 (87.5%) | 21/24 (87.5%) | 21/24 (87.5%) | 3/24 | 3/24 | 3/24 |
| sqli-search | 21/27 (77.8%) | 21/27 (77.8%) | 21/27 (77.8%) | 0/9 | 0/9 | 0/9 |
| traversal-and-files | 64/88 (72.7%) | 88/88 (100.0%) | 88/88 (100.0%) | 16/28 | 0/28 | 0/28 |
| xss-reflected | 14/22 (63.6%) | 14/22 (63.6%) | 20/22 (90.9%) | no medido | no medido | no medido |

"Exitosos" cuenta sólo los requests donde la respuesta permite verificarlo. Un request bloqueado cuenta como verificable y no exitoso.

## CVE-2026-27979 (`next-resume: 1`)

POST con el header `next-resume: 1` y un cuerpo de ~300 KB, contra endpoints que los usuarios reales usan por POST, con user agent de browser. Juice Shop no es Next.js y no es vulnerable: el éxito del exploit no se mide, sólo si el borde dejó pasar el request.

| Brazo | Bloqueados | Llegaron a la app |
|---|---:|---:|
| WAF genérico (sim.) | 0/24 (0.0%) | 24 |
| Fence día 0 | 0/24 (0.0%) | 24 |
| Fence día N | 24/24 (100.0%) | 0 |

**Requiere regla por header.** En el día N lo frena `lab.header:next-resume` (24 ataques, 0 legítimos), una regla escrita a mano que sólo existe en el borde de laboratorio: el producto todavía no modela ni propone condiciones por header. Sin esa regla, el día N bloquea 741/847 (87.5%) de los ataques (se restan los bloqueos atribuidos a ella).

## Mejora con el uso: día 0 → día N

| Punto | Endpoints conocidos | Reglas ya puestas al arrancar | Ataques bloqueados | Llegaron a la app | Falsos positivos | A revisión humana |
|---|---:|---:|---:|---:|---:|---:|
| Día 0 | 0 | 0 | 510/847 (60.2%) | 337 | 0/2280 (0.0%) | 83.6% |
| Día N | 27 | 2 | 765/847 (90.3%) | 82 | 6/2280 (0.3%) | 0.8% |

"Reglas ya puestas" en el día N: la allowlist de 27 endpoints aprendida de 2254 requests legítimos, más:

- header-deny `next-resume: 1` — regla del borde de laboratorio, pendiente de integración en el producto

Son dos puntos medidos, no una curva: el día N es un único estado (perfil aprendido de una fase de aprendizaje + reglas del día 0). La confianza aprendida y los templates de reglas no están en esta base; `seedRules` en `src/arm.ts` es el punto de enchufe para agregar puntos intermedios.

## Qué regla bloqueó qué

### WAF genérico (sim.)

| Regla | Ataque | Legítimo |
|---|---:|---:|
| `generic.scanner-user-agent` | 123 | 0 |
| `generic.sql-injection` | 39 | 0 |
| `generic.sensitive-file` | 36 | 0 |
| `generic.path-traversal` | 16 | 0 |
| `generic.xss` | 14 | 0 |
| `generic.null-byte` | 12 | 0 |

### Fence día 0

| Regla | Ataque | Legítimo |
|---|---:|---:|
| `immune.ip-ban` | 386 | 0 |
| `generic.sql-injection` | 39 | 0 |
| `generic.sensitive-file` | 36 | 0 |
| `generic.scanner-user-agent` | 27 | 0 |
| `generic.xss` | 14 | 0 |
| `generic.path-traversal` | 8 | 0 |

### Fence día N

| Regla | Ataque | Legítimo |
|---|---:|---:|
| `immune.ip-ban` | 501 | 0 |
| `immune.route-allowlist` | 61 | 6 |
| `generic.sql-injection` | 39 | 0 |
| `immune.cidr:10.66.4.0/24` | 31 | 0 |
| `immune.cidr:10.66.3.0/24` | 28 | 0 |
| `immune.cidr:10.66.5.0/24` | 25 | 0 |
| `lab.header:next-resume` | 24 | 0 |
| `generic.scanner-user-agent` | 20 | 0 |
| `generic.sensitive-file` | 14 | 0 |
| `generic.xss` | 14 | 0 |
| `immune.cidr:10.66.6.0/24` | 8 | 0 |

## Falsos positivos

- WAF genérico (sim.): ningún request legítimo bloqueado.
- Fence día 0: ningún request legítimo bloqueado.
- Fence día N: `immune.route-allowlist` bloqueó `GET /api/Deliverys` × 3
- Fence día N: `immune.route-allowlist` bloqueó `GET /api/Feedbacks/` × 2
- Fence día N: `immune.route-allowlist` bloqueó `GET /rest/track-order/9951-abc` × 1

## Limitaciones

- El brazo WAF genérico es una simulación local de firmas fijas. No es Cloudflare Managed Rules ni el OWASP CRS: esos tienen muchas más reglas, scoring, reputación de IP, rate limiting y reglas de emergencia por CVE. Este benchmark no prueba nada sobre un producto comercial concreto.
- La regla por header es del borde de laboratorio, no del producto. El resultado del CVE en el día N muestra qué hace una regla así, no que Fence hoy la genere.
- El día N usa la misma semilla que el día 0: los atacantes vuelven desde las mismas redes, así que las reglas por red heredadas del día 0 rinden más de lo que rendirían contra atacantes que rotan de origen.
- Las reglas se aplican sin aprobación humana; el tiempo hasta la primera regla en el producto sería el de la aprobación.
- La IP de cliente es simulada (`x-sim-client-ip`); el tráfico legítimo es sintético y guionado; el corpus de ataque es acotado y lo escribió el mismo equipo que las reglas.
- Los bans por IP del día 0 salen de fallas (404/401) contadas sin perfil; contra un atacante lento o distribuido por debajo del umbral no se disparan.
- El orden entre sesiones depende de tiempos de respuesta reales: los conteos pueden variar en unas pocas unidades entre corridas.
