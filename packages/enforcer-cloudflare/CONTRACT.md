# Contrato con la API de Cloudflare

Qué campos de Cloudflare leemos y para qué: [`docs/operations/provider-contracts.md`](../../docs/operations/provider-contracts.md).

## Archivos

- `contract/cloudflare-contract.ts`: la lista de campos (`CLOUDFLARE_ENTRYPOINT_FIELDS`,
  `CLOUDFLARE_OWNED_RULE_FIELDS`) y el acceso al parser real. Los schemas zod de `src/index.ts` no se
  exportan, así que el contrato entra por el mismo camino que producción:
  `CloudflareEnforcer.getPolicyStatus` con un `fetch` que devuelve el fixture.
- `contract/shape.ts`: compara un JSON contra la lista y devuelve faltantes, tipos distintos y campos
  desconocidos. Sólo rutas y tipos, nunca valores.
- `contract/fixtures/*.json`: respuesta típica, con campos de más y con campos requeridos de menos.
- `contract/canary.ts` + `scripts/contract-canary.ts`: el canary en vivo.
- `test/contract.test.ts`: los tests de contrato (sin red).

Los fixtures salen del modelo de respuesta de
<https://developers.cloudflare.com/api/resources/rulesets/subresources/phases/methods/get/> y de las formas
que ya usa `test/http-adapter.test.ts`. La regla `immune:contract-fixture` del fixture es la que el adapter
escribe hoy para la policy `contract-fixture` con `hostnames: ["shop.example.com"]`; un test falla si deja
de serlo.

## Tests de contrato

```sh
pnpm --filter @immune/enforcer-cloudflare test
```

Por cada campo `required` de la lista se borra el campo del fixture y se exige que el parser real rechace la
respuesta; por cada campo `optional` o `known`, que la siga aceptando. Si alguien cambia un schema de
`src/index.ts` sin actualizar la lista (o al revés), falla el test de ese campo.

`pnpm typecheck` del paquete no incluye `scripts/`. Para tipar el canary:

```sh
cd packages/enforcer-cloudflare && npx tsc --noEmit -p tsconfig.contract.json
```

## Canary en vivo

Sólo lectura: un `GET /zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint`. El estado de
las reglas `immune:*` se calcula reproduciendo esa misma respuesta, sin más requests. No imprime el token ni
valores de la respuesta. Usa las variables de `scripts/live-verify.ts` (`CLOUDFLARE_TOKEN`); también acepta
`CLOUDFLARE_API_TOKEN`, el nombre que figura en el README. Alcanza con permiso Zone WAF Read.

```sh
cd packages/enforcer-cloudflare
CLOUDFLARE_TOKEN=... CLOUDFLARE_ZONE_ID=... npx tsx scripts/contract-canary.ts
```

Correrlo con `npx tsx` desde el paquete: `pnpm --filter … exec` convierte cualquier código de salida en 1.

| Código | Significado |
| --- | --- |
| 0 | La respuesta cumple el contrato |
| 1 | Contrato roto: el parser rechazó la respuesta, o falta o cambió de tipo un campo que usamos |
| 2 | No se pudo correr: faltan variables, HTTP distinto de 2xx, sin red |
| 3 | El parser acepta, pero hay campos que no conocemos (salen listados con `+ UNKNOWN`) |
| 4 | Nada para validar: la zona no tiene entry point de reglas custom (HTTP 404) |

Con código 3, revisar cada campo y sumarlo a `contract/cloudflare-contract.ts` como `known`. Si lo
desconocido es `action_parameters` en una regla `immune:*`, es urgente: esa regla se lee como `drifted`.
