# @immune/log-sources

Fuentes de logs HTTP además del drain de Vercel. Todas producen el mismo `NormalizedLogEntry` de
`@immune/log-drain/vercel` y alimentan el mismo detector (`@immune/log-drain/detector`). Sin base de
datos y sin estado: la red sólo aparece en el cliente de Datadog, con `fetch` inyectable.

```
Datadog Logs Search API ── searchDatadogLogs ── normalizeDatadogEvents ─┐
NDJSON / JSON cualquiera ── parseGenericLogs ───────────────────────────┴─ NormalizedLogEntry[] ── ingestEntries ── Finding[]
```

| Subpath | Qué exporta |
|---|---|
| `@immune/log-sources/datadog` | `pullDatadogLogs`, `searchDatadogLogs`, `normalizeDatadogEvents`, `mapDatadogEvent`, `datadogFieldMappingSchema`, `DEFAULT_DATADOG_FIELD_MAPPING` |
| `@immune/log-sources/datadog-intake` | `labSeedDatadogLogs`, `buildLabIntakeBatches`, `LAB_SYNTHETIC_TAG` — **utilidad de laboratorio** |
| `@immune/log-sources/generic` | `parseGenericLogs`, `mapGenericRecord` |
| `@immune/log-sources/fields` | `fieldMappingSchema`, `readPath`, `readFirst` |
| `@immune/log-sources/normalize` | `normalizeFields`, `extractPath`, `parseTimestamp` |
| `@immune/log-sources/datadog-site` | `DATADOG_SITES`, `parseDatadogSite` |
| `@immune/log-sources/datadog-http` | `DatadogError`, `FetchLike` |

## Datadog: pull por la Logs Search API

`POST https://api.<site>/api/v2/logs/events/search`, verificado contra
<https://docs.datadoghq.com/api/latest/logs/> (sección *Search logs (POST)*) el 2026-12-13.

- Request: `{ filter: { query, from, to, indexes? }, sort: "timestamp", page: { limit, cursor? } }`.
  `from`/`to` se reciben en epoch ms y se envían en ISO 8601.
- Response: `data[].attributes.timestamp` (ISO 8601), `data[].attributes.attributes` (atributos propios
  del log) y `meta.page.after` (cursor de la página siguiente). Se valida con zod; un evento con forma
  inesperada se cuenta como `invalid_event` y no descarta la página.
- Headers `DD-API-KEY` y `DD-APPLICATION-KEY`. `redirect: "error"`: las keys van en headers propios y un
  redirect las reenviaría a otro host.
- Sitio contra lista cerrada (`datadoghq.com`, `datadoghq.eu`, `us3.datadoghq.com`, `us5.datadoghq.com`,
  `ap1.datadoghq.com`); cualquier otro valor es `invalid_site` sin hacer ningún request.
- Topes (configurables, defaults en `DEFAULT_DATADOG_SEARCH_LIMITS`): 1000 eventos por página, 20 páginas,
  20 000 eventos, 15 s por request, 32 MB por respuesta. Si un tope corta la búsqueda, el resultado dice
  cuál en `truncated`.
- 429: se espera lo que indica `X-RateLimit-Reset` (segundos hasta el próximo reset, según
  <https://docs.datadoghq.com/api/latest/rate-limits/>) o `Retry-After`; sin header, 1 s, 2 s, 4 s. Hasta
  3 reintentos, y nunca una espera mayor a 30 s: si el reset está más lejos, devuelve `rate_limited` con
  `retryAfterMs`.
- Errores como `Result`: `invalid_site`, `invalid_config`, `http` (con el texto de `errors[]`),
  `rate_limited`, `timeout`, `network`, `response_too_large`, `invalid_response`. Todo detalle pasa por
  una redacción que reemplaza las keys por `[redacted]`.

### Mapeo de atributos

Default, desde los atributos estándar (<https://docs.datadoghq.com/standard-attributes/?product=log>):

| Campo | Atributo |
|---|---|
| `timestamp` | timestamp del evento (`data[].attributes.timestamp`) |
| `ip` | `network.client.ip` |
| `method` | `http.method` |
| `path` | `http.url_details.path`, si no el path de `http.url` |
| `status` | `http.status_code` |
| `userAgent` | `http.useragent` |
| `country` | `network.client.geoip.country.iso_code` |
| `asn` | sin default |

Cada atributo se busca anidado (`{ http: { method } }`), como clave con puntos (`{ "http.method" }`) o
mezclado. El remapeo es declarativo: cada campo acepta un path o una lista que se prueba en orden.

```ts
import { datadogFieldMappingSchema, pullDatadogLogs } from "@immune/log-sources/datadog";

const mapping = datadogFieldMappingSchema.parse({
  ip: ["req.forwarded_for", "req.remote_addr"],
  method: "req.verb",
  path: "req.uri",
  status: "res.code",
  timestamp: "req.started_at",
  timestampFormat: "epoch-seconds",
});
const pulled = await pullDatadogLogs(
  { site: "datadoghq.com", apiKey, applicationKey },
  { query: "service:web", from: Date.now() - 15 * 60_000, to: Date.now() },
  mapping,
);
```

Los eventos que no mapean se cuentan por motivo en `skipped` (`missing_ip`, `invalid_status`,
`timestamp_out_of_range`, `duplicate`, …) y se descartan. `entries` sale ordenado por timestamp.

### Keys

1. **API key**: *Organization Settings → API Keys → New Key*.
2. **Application key**: *Organization Settings → Application Keys → New Key*
   (<https://app.datadoghq.com/organization-settings/application-keys>). Al crearla, limitá los scopes a
   **`logs_read_data`**: es el permiso que la doc pide para este endpoint. Sin scopes la key hereda todos
   los permisos del usuario que la creó. Si la org usa restricción por índice puede hacer falta además
   `logs_read_index_data`.
3. Para sembrar logs (sólo laboratorio) alcanza la API key; la intake no usa Application key.

Referencia: <https://docs.datadoghq.com/account_management/api-app-keys/>.

## Datadog: sembrar una cuenta de prueba (laboratorio)

`labSeedDatadogLogs` manda `NormalizedLogEntry[]` a `POST https://http-intake.logs.<site>/api/v2/logs`
(sección *Send logs* de la misma doc) con `DD-API-KEY`. **No es parte del producto**: Immune nunca escribe
en el Datadog de un cliente. Existe para que una cuenta vacía tenga logs HTTP que el pull pueda leer.

- Todo log sembrado lleva el tag `immune_synthetic:true` (`LAB_SYNTHETIC_TAG`), que no se puede quitar.
- Límites documentados: 5 MB por payload sin comprimir, 1000 logs por array, 1 MB por log, y fecha hasta
  18 horas en el pasado. Los defaults (`DATADOG_INTAKE_LIMITS`) quedan por debajo: 4 MB, 1000 logs, 256 KB
  y 17 horas. Lo que no entra se cuenta en `skipped` (`tooOld`, `inFuture`, `oversized`) y no se envía.
- Cada log lleva los atributos estándar que lee el mapeo default, más `timestamp` en ISO 8601.
- Sin reintentos: ante el primer batch que falla devuelve el error y cuántos logs ya habían entrado.

## Genérico: NDJSON / JSON con mapeo declarado

Vía de escape para cualquier otra fuente.

```ts
import { fieldMappingSchema } from "@immune/log-sources/fields";
import { parseGenericLogs } from "@immune/log-sources/generic";

const mapping = fieldMappingSchema.parse({
  timestamp: "ts",
  timestampFormat: "epoch-ms", // "iso8601" | "epoch-ms" | "epoch-seconds"
  ip: "client.ip",
  method: "req.method",
  path: "req.url",
  status: "res.status",
  userAgent: "req.headers.user-agent",
});
const parsed = parseGenericLogs(rawBody, mapping);
```

Acepta NDJSON o un array JSON. Caps (`DEFAULT_GENERIC_PARSE_LIMITS`): 8 MB por batch (se rechaza entero
con `batch_too_large`), 64 KB por línea y 20 000 entradas (se cuentan y descartan). Las líneas inválidas
se cuentan por motivo en `skipped`. `entries` sale en el orden de entrada: ordenalo por timestamp antes
del detector.

## Seguridad de parseo (común a todas las fuentes)

`normalizeFields` es el único lugar donde un valor externo se convierte en `NormalizedLogEntry`:

- IP validada como IPv4 o IPv6 con `parseIp` de `@immune/log-drain/ip` (una lista `a, b` no pasa).
- Path separado de query y fragmento; acepta path o URL `http(s)` absoluta; truncado a 2048.
- Método contra lista conocida (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, CONNECT, TRACE).
- Status entero entre 100 y 599.
- Timestamp en el formato declarado y dentro de `[now − 400 días, now + 1 día]` (configurable).
- User agent truncado a 512. País (alpha-2) y ASN son opcionales: un valor malformado se ignora.
- Los paths de mapeo sólo leen propiedades propias: no alcanzan la cadena de prototipos.

## Corrida en vivo

`scripts/datadog-live.ts` usa `DD_API_KEY`, `DD_APP_KEY` (sólo `pull`) y `DD_SITE` (default
`datadoghq.com`). Nunca imprime las keys. Desde `packages/log-sources`:

```sh
DD_API_KEY=... DD_SITE=datadoghq.com pnpm datadog:seed
DD_API_KEY=... DD_APP_KEY=... DD_SITE=datadoghq.com pnpm datadog:pull --run <id> --expect <n>
```

- `seed` genera 1390 logs sintéticos de los últimos 75 minutos: 14 ventanas de 5 minutos con 90 requests
  normales desde 192.0.2.0/24 y 203.0.113.0/24, y en la última un pico de 130 requests desde
  198.51.100.0/24 con user agent de `sqlmap` contra `/.env`, `/wp-login.php`, `/.git/config` y
  `/admin/config.php`. Los tres rangos son de documentación (RFC 5737). Imprime el `--run` y el
  `--expect` para el paso siguiente.
- `pull` busca `immune_synthetic:true immune_seed_run:<id>` en las últimas 3 horas, reintenta mientras
  falten eventos (`--attempts`, default 8; `--wait-ms`, default 15000), normaliza, pasa todo por el
  detector con su configuración default y lista los hallazgos. Sale con 0 si hubo al menos uno.

## Cómo sumarlo al control plane (propuesta, no implementado)

Hoy existe `POST /v1/integrations/vercel/log-drain/:drainId` y las tablas `log_drains` y
`log_drain_proposals` (`apps/control-plane/src/services/log-drains.ts`). Todo lo que viene después del
parseo en `ingestVercelBatch` — lock del drain, `restoreState`, `ingestEntries`, `applyFindings`,
contadores, evento — no depende de Vercel. Datadog entra como una fuente *pull* sobre esa misma mitad:

1. **Extraer la mitad común** de `ingestVercelBatch` a `ingestEntriesForDrain(ctx, drain, entries,
   reportMeta)`. Vercel y Datadog la llaman con sus `NormalizedLogEntry[]`.
2. **Tabla**: reusar `log_drains` con `provider = "datadog"` (las propuestas ya se deduplican por origen
   en `log_drain_proposals`, sin importar la fuente). Migración:
   - `mode text not null default 'push'` (`'push' | 'pull'`).
   - `credentials jsonb`: `{ apiKey, applicationKey }` cifradas en reposo. Hoy `secret` guarda en claro el
     secreto de firma del drain; dos keys con lectura de logs del cliente no deberían seguir ese camino.
     Para filas pull, `secret` queda vacío (o pasa a nullable).
   - `pull_cursor bigint`: `to` de la última búsqueda completa.
   - `next_pull_at bigint` + índice `(mode, next_pull_at)` para que el job encuentre lo que vence.
   - En `settings`: `datadog: { site, query, indexes?, mapping? }`, validado al registrar con
     `parseDatadogSite` y `datadogFieldMappingSchema`.
3. **Endpoints** (`auth: "user"`, `scope: "integrations:write"`, con `tenant_id` en toda query):
   - `POST /v1/integrations/datadog/log-sources`: registra y hace una búsqueda de prueba de 1 evento
     antes de guardar, para devolver el 403 de Datadog en el momento y no en el primer job.
   - `GET /v1/integrations/datadog/log-sources`: lista con contadores; nunca devuelve las keys.
   - `DELETE …/:id`: soft delete, igual que los drains.
   No hay endpoint público de ingesta: Immune es quien llama a Datadog.
4. **Job del worker** `log-source-pull` en `SCHEDULES` (`everyMs: 60_000`), mismo criterio que los demás:
   re-deriva su trabajo de la base. Por cada fila `mode = 'pull'` con `next_pull_at <= now`, bajo lock:
   `from = pull_cursor`, `to = now − 60 s` (margen de indexación), `pullDatadogLogs`, geo si hay
   resolver, `ingestEntriesForDrain`, y avanza `pull_cursor = to` **sólo si la búsqueda terminó sin
   `truncated`**. Si truncó, el cursor avanza hasta el timestamp de la última entrada recibida. En
   `rate_limited` reprograma `next_pull_at = now + retryAfterMs`; en `http 403` marca la fuente en error
   y deja de reintentar hasta que se actualicen las keys.
5. `log-drain-window-close` ya cierra las ventanas de una fuente que queda en silencio; sirve igual.

Punto abierto: el detector descarta entradas más viejas que una ventana respecto de la abierta. Si la
indexación de Datadog atrasa más que el margen de 60 s, esas entradas se pierden; la alternativa es
solapar la ventana de búsqueda y deduplicar por `id` de evento entre corridas.

## Sin verificar contra el servicio real

Nada de este paquete se ejecutó contra Datadog: los tests usan un `fetch` falso y el script en vivo no se
corrió. Supuestos que la corrida tiene que confirmar:

- **Autenticación de la búsqueda.** La doc actual de *Search logs* muestra sólo
  `Authorization: Bearer <Personal/Service Access Token>` y ya no menciona `DD-API-KEY` +
  `DD-APPLICATION-KEY` en esa página. Este cliente usa el par de keys, que es lo pedido y lo que la página
  de API/App keys sigue describiendo, pero la misma página recomienda access tokens para integraciones
  nuevas. Si la búsqueda responde 401/403 con keys válidas, es lo primero a revisar.
- **`page.limit` máximo.** La doc da el default (10) y no el máximo; se asume 1000.
- **Rate limit de la búsqueda.** La doc no publica el número; se confía en los headers `X-RateLimit-*`.
- **Nombres de atributos.** `http.url_details.*` y `network.client.geoip.country.iso_code` se leyeron en
  la doc. `http.method`, `http.status_code`, `http.useragent`, `http.url` y `network.client.ip` no se
  pudieron leer (la página llegó truncada) y vienen de la convención conocida. No hay default para ASN
  porque no se encontró un atributo estándar documentado.
- **Atributos sembrados.** Se asume que un log JSON enviado por intake conserva sus claves extra
  (`http`, `network`) como atributos y que la búsqueda los devuelve en `attributes.attributes`; la doc de
  intake no lo afirma. También que `timestamp` en ISO 8601 se toma como fecha oficial del log (está en la
  lista de atributos de fecha por default de los pipelines).
- **Búsqueda por tag.** Se asume que `immune_synthetic:true immune_seed_run:<id>` matchea los `ddtags`
  enviados por intake.
- **Indexación.** Se asume que la cuenta trial indexa los logs recibidos (índice default sin filtros de
  exclusión) y que quedan buscables dentro de los ~2 minutos de reintentos de `pull`.
- **Sitios.** La doc lista además `ap2.datadoghq.com`, `uk1.datadoghq.com` y los de gobierno; quedaron
  fuera de la lista cerrada a propósito y se agregan en `DATADOG_SITES`.
- **Forma del error 429.** El ejemplo de la doc para 429 es inconsistente (muestra un 400); el cliente no
  depende del body en ese caso.
