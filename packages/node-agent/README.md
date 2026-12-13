# @immune/node

Agente in-app: engancha el servidor HTTP del proceso, evalúa las policies del bundle firmado y exporta
telemetría al control plane.

## Arranque

Preload, configurado por variables `IMMUNE_*`:

```sh
node --require @immune/node/register server.js
node --import @immune/node/register server.mjs
```

O explícito, antes de importar el framework:

```js
const { immune } = await import("@immune/node");
await immune.initialize({ apiKey, applicationId, controlPlaneUrl });
```

Con `autoInstrument` (default) el agente parchea `http.Server` / `https.Server`, así que no hace falta tocar
la app. Con `autoInstrument: false` hay que enganchar a mano: `immune.wrapListener(listener)` para
`http.createServer`, `immune.expressMiddleware()` para Express.

## Plantilla de ruta por framework

La telemetría y el scope de las policies usan la plantilla de la ruta (`/api/accounts/:slug`), no el path
concreto. De dónde sale:

| Framework | Fuente | Qué hay que hacer |
| --- | --- | --- |
| Express 4 / 5 | `req.route.path` + `req.baseUrl`, que Express escribe en el request crudo | nada |
| Fastify 4 / 5 | hook `onRequest` del agente | nada si el agente se inicializa antes de crear la instancia; si no, registrar el plugin |
| Next.js, `http` pelado | no hay plantilla disponible | se reporta el path normalizado (`/api/items/42` → `/api/items/:id`) |

### Fastify

Fastify guarda la ruta matcheada en su propio wrapper (`request.routeOptions.url`), no en el
`IncomingMessage`, y el agente sólo ve el request crudo. Por eso necesita un hook `onRequest` que copie la
plantilla (con el prefix incluido) al request crudo.

Ese hook se agrega solo: el agente se suscribe al canal `fastify.initialization` de `diagnostics_channel`,
que Fastify publica al construir cada instancia. Funciona siempre que `immune.initialize()` (o el preload)
corra **antes** de `fastify()` y `autoInstrument` no esté apagado.

Si la instancia se crea antes de inicializar el agente, o con `autoInstrument: false`, registrá el plugin:

```js
const app = fastify();
app.register(immune.fastifyPlugin());
```

El plugin no se encapsula (cubre toda la app aunque se registre dentro de otro plugin) y es idempotente con
el auto-registro. Con `autoInstrument: false` además hay que enganchar el servidor:
`fastify({ serverFactory: (handler) => http.createServer(immune.wrapListener(handler)) })`.

Las rutas sin match (404) no tienen plantilla y caen al path normalizado. En Fastify < 4.10 se usa
`request.routerPath`.

## Inventario

En el registro el agente reporta dependencias y frameworks instalados leyendo los `package.json` desde la
raíz de la app. La raíz se busca desde el script de entrada; si ese script es el binario de una dependencia
(`next start`, `nest start`, `tsx`…), se busca desde `process.cwd()`. También se reportan los frameworks ya
cargados por CommonJS aunque ningún `package.json` los declare. Un framework cuya versión no se puede leer
se reporta con versión `unknown`.
