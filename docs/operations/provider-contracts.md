# Contratos con proveedores externos

Vercel, Cloudflare y Datadog pueden cambiar un campo de su API sin avisarnos. Este documento lista, por
proveedor, qué endpoint consumimos, de qué campos dependemos y cómo nos enteramos si cambian.

Hay dos controles:

- **Tests de contrato** (CI, sin red). Corren con `pnpm test`. Pasan fixtures guardados por el parser real
  de cada paquete. Atan la lista de campos de este documento al schema zod: si uno cambia sin el otro, falla
  un test.
- **Canary** (en vivo, sólo lectura, un request). Lo corre quien tenga los tokens. Pasa la respuesta real
  por el mismo parser y la compara con la lista de campos.

La fuente de verdad de cada lista es el archivo `contract/*-contract.ts` del paquete; las tablas de abajo
lo reflejan. En las tablas, **requerido** quiere decir que sin el campo el parser rechaza la respuesta, y
**opcional** que lo leemos si viene.

Todos los canaries usan los mismos códigos de salida:

| Código | Significado | Qué hacer |
| --- | --- | --- |
| 0 | La respuesta cumple el contrato | Nada |
| 1 | Contrato roto | El proveedor cambió algo que usamos: frenar deploys del adapter y ajustar el schema |
| 2 | No se pudo correr | Revisar variables, permisos del token y red; no dice nada del contrato |
| 3 | Campos desconocidos | El parser sigue aceptando; revisar los campos listados y sumarlos a la lista |
| 4 | Nada para validar | No hay configuración o eventos para mirar; repetir contra una cuenta con datos |

Ningún canary imprime tokens ni valores de la respuesta: sólo rutas (`rules[1].active`) y tipos.

## Vercel

- **Paquete:** `packages/enforcer-vercel`. Detalle en su [`CONTRACT.md`](../../packages/enforcer-vercel/CONTRACT.md).
- **Endpoint:** `GET https://api.vercel.com/v1/security/firewall/config/active?projectId=…&teamId=…`
  ([doc](https://vercel.com/docs/rest-api/reference/endpoints/security/read-firewall-configuration)).
- **Estado:** verificado en vivo por `scripts/live-verify.ts` y `scripts/live-verify-origin.ts`
  (deploy, lectura, drift y rollback). El canary de contrato todavía no se corrió en vivo.

Campos de la configuración:

| Campo | Uso | Para qué |
| --- | --- | --- |
| `firewallEnabled` | requerido | Con el firewall apagado se rechaza el deploy y el estado es `drifted` |
| `rules` | requerido | Dónde buscamos la regla de cada policy |
| `rules[].id` | requerido | `resourceId` del recibo; destino de `rules.remove` |
| `rules[].name` | requerido | Ownership: tiene que ser `ruleName(policyId)` |
| `rules[].active` | requerido | Una regla inactiva se lee como `drifted` |
| `rules[].description` | opcional | Marcador `immune-<revisión>-<digest>` |
| `rules[].valid` | opcional | `valid === false` se lee como `drifted` |
| `rules[].conditionGroup` | opcional | Digest de las condiciones (ver abajo) |
| `rules[].action` | opcional | Tiene que ser un deny simple (ver abajo) |

En las reglas que son nuestras (nombre `immune-…`) la lectura es estricta. Un campo de más ahí no rompe el
parseo: hace que la regla se lea como `drifted`.

| Campo de una regla `immune-*` | Uso | Para qué |
| --- | --- | --- |
| `description` | requerido | Sin el marcador hay `Ownership conflict` |
| `conditionGroup[].conditions[].type`, `.op`, `.value` | requerido | Entran en el digest que detecta ediciones externas |
| `conditionGroup[].conditions[].neg` | opcional | Sólo `false` o ausente |
| `action.mitigate.action` | requerido | Tiene que ser `"deny"` |
| `action.mitigate.actionDuration`, `.rateLimit`, `.redirect`, `.bypassSystem` | opcional | Sólo `null` o ausente |

Conocidos y no leídos: `ownerId`, `projectKey`, `id`, `version`, `updatedAt`, `crs`, `ips`, `changes`,
`managedRules`, `botIdEnabled`, `botIdRoutes`, `conditions`, `logHeaders`, `rulesets`,
`rules[].validationErrors`.

Fuera de este contrato: `GET /v2/teams/{teamId}` (`billing.plan`), que sólo se usa para informar el límite
de reglas en `capabilities()` y cae a `"unknown"` si falla.

```sh
cd packages/enforcer-vercel
VERCEL_TOKEN=... VERCEL_PROJECT_ID=... VERCEL_TEAM_ID=... npx tsx scripts/contract-canary.ts
```

## Cloudflare

- **Paquete:** `packages/enforcer-cloudflare`. Detalle en su [`CONTRACT.md`](../../packages/enforcer-cloudflare/CONTRACT.md).
- **Endpoint:** `GET https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint`
  ([doc](https://developers.cloudflare.com/api/resources/rulesets/subresources/phases/methods/get/)).
  Las respuestas de `POST`, `PATCH` y `DELETE` sobre `/rulesets/{id}/rules` devuelven el mismo ruleset y
  pasan por el mismo schema.
- **Estado:** verificado en vivo por `scripts/live-verify.ts` (quarantine, intentos de bypass, user agent,
  rollback). El canary de contrato todavía no se corrió en vivo.

| Campo | Uso | Para qué |
| --- | --- | --- |
| `success` | requerido | Tiene que ser `true` |
| `result` | requerido | El ruleset del entry point |
| `result.id` | requerido | Arma `/rulesets/{id}/rules` para crear, actualizar y borrar |
| `result.rules` | opcional | Dónde buscamos la regla de cada policy; ausente equivale a vacío |
| `result.rules[].id` | requerido | `resourceId` del recibo; destino de `PATCH` y `DELETE` |
| `result.rules[].ref` | opcional | Ownership: tiene que ser `immune:<policyId>` |
| `result.rules[].description` | opcional | Marcador `immune:<revisión>:<digest>` |
| `result.rules[].expression` | opcional | Se hashea y se compara con el marcador |
| `result.rules[].action` | opcional | Tiene que ser `"block"` en las nuestras |
| `result.rules[].enabled` | opcional | `enabled === false` se lee como `drifted` |
| `result.rules[].action_parameters` | opcional | Tiene que estar ausente en las nuestras |

En las reglas que son nuestras (`ref` `immune:…`), `description`, `expression` y `action` pasan a ser
necesarios: sin `description` hay `Ownership conflict`, sin los otros dos la regla se lee como `drifted`.
Si Cloudflare empezara a devolver `action_parameters` en reglas `block`, todas se leerían como `drifted`.

Conocidos y no leídos: `errors`, `messages`, `result.name`, `result.description`, `result.kind`,
`result.version`, `result.phase`, `result.last_updated`, `result.rules[].version`, `.last_updated`,
`.categories`, `.logging`, `.exposed_credential_check`, `.ratelimit`.

Fuera de este contrato: `GET /zones/{zone_id}` (`result.plan.name`), que sólo se usa para informar el
límite de reglas en `capabilities()` y cae a `"unknown"` si falla.

```sh
cd packages/enforcer-cloudflare
CLOUDFLARE_TOKEN=... CLOUDFLARE_ZONE_ID=... npx tsx scripts/contract-canary.ts
```

## Datadog

- **Paquete:** `packages/log-sources`. Detalle en su [`CONTRACT.md`](../../packages/log-sources/CONTRACT.md).
- **Estado:** doc + fixture. Ningún test ni canary corrió todavía contra Datadog real.

### Logs Search API v2

- **Endpoint:** `POST https://api.{site}/api/v2/logs/events/search`
  ([doc](https://docs.datadoghq.com/api/latest/logs/#search-logs-post)).

| Campo | Uso | Para qué |
| --- | --- | --- |
| `data` | opcional | Los eventos de la página; ausente equivale a ninguno |
| `data[].attributes` | requerido | Sin él el evento se descarta como `invalid_event` |
| `data[].attributes.timestamp` | requerido | Hora de la entrada (ISO 8601; aceptamos epoch ms). Sin él el evento se descarta, salvo que el mapeo nombre otro atributo |
| `data[].attributes.attributes` | requerido | Los atributos propios del log: de ahí salen IP, método, path, status, user agent, país y ASN |
| `data[].id` | opcional | Descarta duplicados entre páginas (máximo 256 caracteres) |
| `meta.page.after` | opcional | Cursor de la página siguiente; ausente termina la búsqueda |
| `meta.status` | opcional | `"timeout"` se informa como resultados parciales |
| `meta.warnings[].code`, `.title`, `.detail` | opcional | Se muestran al operador |

Conocidos y no leídos: `data[].type`, `data[].attributes.host`, `.message`, `.service`, `.status`, `.tags`,
`meta.elapsed`, `meta.request_id`, `links`.

Dentro de `data[].attributes.attributes` no hay contrato con Datadog: el contenido lo define el pipeline de
logs del cliente. El mapeo default espera los nombres estándar de Datadog (`network.client.ip`,
`http.method`, `http.url_details.path` o `http.url`, `http.status_code`, `http.useragent`,
`network.client.geoip.country.iso_code`) y se puede redefinir por fuente.

También dependemos de dos cosas que no son el cuerpo: el header `X-RateLimit-Reset` (o `Retry-After`) en un
429, en segundos, y el formato de error `{"errors": ["texto"]}` o `{"errors": [{"title", "detail"}]}`. Si
cambian, perdemos la espera exacta y el detalle del error, no datos.

```sh
cd packages/log-sources
DD_API_KEY=... DD_APP_KEY=... DD_SITE=datadoghq.com npx tsx scripts/datadog-contract-canary.ts
```

### HTTP intake (sólo laboratorio)

- **Endpoint:** `POST https://http-intake.logs.{site}/api/v2/logs`
  ([doc](https://docs.datadoghq.com/api/latest/logs/#send-logs)). Lo usa `labSeedDatadogLogs` para llenar
  cuentas de prueba; no es parte del producto.
- **De qué dependemos:** sólo del status. Cualquier 2xx cuenta el lote como enviado (la doc dice 202 con
  `{}`); el cuerpo no se lee. Un 429 se informa como `rate_limited`.
- **Sin canary:** el endpoint escribe, y los canaries son sólo lectura. Lo cubre `pnpm datadog:seed`.
- **Límites documentados que respetamos al armar lotes:** 5 MB por payload, 1000 entradas, 1 MB por log,
  18 horas de antigüedad.

## Cuándo correr los canaries

- Antes de cada release que toque un adapter o el conector de Datadog.
- De forma periódica (propuesta: diaria) desde un job con tokens de sólo lectura. No está implementado: hoy
  los corre una persona.
- Cuando un cliente reporta reglas `drifted` o pulls vacíos sin causa aparente.

## Cuando cambia un campo

1. Confirmar con la doc del proveedor que el cambio es intencional.
2. Actualizar el schema zod del paquete y la lista de `contract/*-contract.ts` en el mismo cambio.
3. Actualizar el fixture típico para que refleje la forma nueva.
4. Correr los tests del paquete y volver a correr el canary: tiene que dar 0.
