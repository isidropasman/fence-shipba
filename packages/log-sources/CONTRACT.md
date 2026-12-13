# Contrato con la API de Datadog

Qué campos de Datadog leemos y para qué: [`docs/operations/provider-contracts.md`](../../docs/operations/provider-contracts.md).

## Archivos

- `contract/datadog-contract.ts`: la lista de campos (`DATADOG_SEARCH_FIELDS`) y el acceso al parser real.
  `searchResponseSchema` y `eventSchema` de `src/datadog.ts` no se exportan, así que el contrato entra por
  el mismo camino que producción: `searchDatadogLogs` con un `fetch` que devuelve el fixture, y
  `mapDatadogEvent` sobre cada evento.
- `contract/shape.ts`: compara un JSON contra la lista y devuelve faltantes, tipos distintos y campos
  desconocidos. Sólo rutas y tipos, nunca valores.
- `contract/fixtures/search.*.json`: respuesta típica de la Logs Search API, con campos de más y con campos
  requeridos de menos. `contract/fixtures/intake.*.json`: cuerpos del intake (202 documentado, 202 con
  campos de más, 400).
- `contract/canary.ts` + `scripts/datadog-contract-canary.ts`: el canary en vivo.
- `test/datadog-contract.test.ts`: los tests de contrato (sin red).

Los fixtures salen del modelo y el ejemplo de respuesta de
<https://docs.datadoghq.com/api/latest/logs/#search-logs-post> y
<https://docs.datadoghq.com/api/latest/logs/#send-logs>, y de `test/fake-datadog.ts`. Los atributos HTTP
del evento usan los nombres estándar de Datadog, que son los del mapeo default.

## Tests de contrato

```sh
pnpm --filter @immune/log-sources test
```

Por cada campo `required` de la lista se borra el campo del fixture y se exige que el evento no pueda
convertirse en una entrada de log; por cada campo `optional` o `known`, que la respuesta se siga parseando
y normalizando. Si alguien cambia un schema de `src/datadog.ts` sin actualizar la lista (o al revés), falla
el test de ese campo.

Del intake sólo leemos el status: los tests fijan que un 202 cuenta el lote como enviado con cualquier
cuerpo, y que un 400 falla con el status y el motivo del proveedor.

## Canary en vivo

Sólo lectura: un `POST /api/v2/logs/events/search` con `page.limit: 1`, una página, sin reintentos. El
intake no tiene canary porque escribe. No imprime las keys ni valores de la respuesta. Usa las variables de
`scripts/datadog-live.ts`.

```sh
cd packages/log-sources
DD_API_KEY=... DD_APP_KEY=... DD_SITE=datadoghq.com npx tsx scripts/datadog-contract-canary.ts
```

Opcionales: `DD_CANARY_QUERY` (default `*`) y `DD_CANARY_WINDOW_MINUTES` (default 1440, máximo 43200).
Para ejercitar también el mapeo default conviene apuntar a logs HTTP, por ejemplo los que deja
`pnpm datadog:seed`: `DD_CANARY_QUERY='immune_synthetic:true' DD_CANARY_WINDOW_MINUTES=180`.

Correrlo con `npx tsx` desde el paquete: `pnpm --filter … exec` convierte cualquier código de salida en 1.

| Código | Significado |
| --- | --- |
| 0 | La respuesta cumple el contrato |
| 1 | Contrato roto: un schema rechazó la respuesta o el evento, o falta o cambió de tipo un campo que usamos |
| 2 | No se pudo correr: faltan variables, site desconocido, HTTP distinto de 2xx (incluye 429), sin red |
| 3 | El parser acepta, pero hay campos que no conocemos (salen listados con `+ UNKNOWN`) |
| 4 | Nada para validar: la búsqueda no devolvió eventos |

Un evento que el schema acepta pero el mapeo default no normaliza (por ejemplo `missing_ip` en un log que no
es HTTP) no es una rotura de contrato: depende de los atributos del log del cliente. El canary lo informa y
sale con 0.
