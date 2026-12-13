# Contrato con la API de Vercel

Qué campos de Vercel leemos y para qué: [`docs/operations/provider-contracts.md`](../../docs/operations/provider-contracts.md).

## Archivos

- `contract/vercel-contract.ts`: la lista de campos (`VERCEL_CONFIG_FIELDS`, `VERCEL_OWNED_RULE_FIELDS`) y el
  acceso al parser real. Los schemas zod de `src/index.ts` no se exportan, así que el contrato entra por el
  mismo camino que producción: `VercelEnforcer.getPolicyStatus` con un `fetch` que devuelve el fixture.
- `contract/shape.ts`: compara un JSON contra la lista y devuelve faltantes, tipos distintos y campos
  desconocidos. Sólo rutas y tipos, nunca valores.
- `contract/fixtures/*.json`: respuesta típica, con campos de más y con campos requeridos de menos.
- `contract/canary.ts` + `scripts/contract-canary.ts`: el canary en vivo.
- `test/contract.test.ts`: los tests de contrato (sin red).

Los fixtures salen del schema de respuesta documentado en
<https://vercel.com/docs/rest-api/reference/endpoints/security/read-firewall-configuration> y de las formas
que ya usa `test/http-adapter.test.ts`. El ejemplo de esa página muestra los booleanos como texto
(`"false"`) y `version` como `"123"`; el schema de la misma página dice `boolean` y `number`, y es lo que
usan los fixtures. La regla `immune-contract-fixture-…` del fixture es la que el adapter escribe hoy para la
policy `contract-fixture`; un test falla si deja de serlo. La página no documenta el contenido de
`conditionGroup[].conditions[]` ni de `action.mitigate`: en el fixture, `neg: false` y los `null` de
`mitigate` son lo que el schema de `inspect` tolera, no algo citado de la doc. El canary en vivo es el que
lo confirma.

## Tests de contrato

```sh
pnpm --filter @immune/enforcer-vercel test
```

Por cada campo `required` de la lista se borra el campo del fixture y se exige que el parser real rechace la
respuesta; por cada campo `optional` o `known`, que la siga aceptando. Si alguien cambia un schema de
`src/index.ts` sin actualizar la lista (o al revés), falla el test de ese campo.

`pnpm typecheck` del paquete no incluye `scripts/`. Para tipar el canary:

```sh
cd packages/enforcer-vercel && npx tsc --noEmit -p tsconfig.contract.json
```

## Canary en vivo

Sólo lectura: un `GET /v1/security/firewall/config/active`. No imprime el token ni valores de la respuesta.
Usa las mismas variables que `scripts/live-verify.ts`.

```sh
cd packages/enforcer-vercel
VERCEL_TOKEN=... VERCEL_PROJECT_ID=... VERCEL_TEAM_ID=... npx tsx scripts/contract-canary.ts
```

Correrlo con `npx tsx` desde el paquete: `pnpm --filter … exec` convierte cualquier código de salida en 1.

| Código | Significado |
| --- | --- |
| 0 | La respuesta cumple el contrato |
| 1 | Contrato roto: el parser rechazó la respuesta, o falta o cambió de tipo un campo que usamos |
| 2 | No se pudo correr: faltan variables, HTTP distinto de 2xx, sin red |
| 3 | El parser acepta, pero hay campos que no conocemos (salen listados con `+ UNKNOWN`) |
| 4 | Nada para validar: el proyecto todavía no tiene configuración de firewall (HTTP 404) |

Con código 3, revisar cada campo y sumarlo a `contract/vercel-contract.ts` como `known`. Si el campo nuevo
está dentro de `conditionGroup` o `action` de una regla `immune-*`, es urgente: esos schemas son estrictos y
la regla pasa a leerse como `drifted`.
