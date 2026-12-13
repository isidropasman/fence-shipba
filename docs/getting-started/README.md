# Connect an Express application

Five-minute target for an existing long-running Node app with a running control plane and an application key. Elapsed installation time has not been measured. Use Node ≥20.11 and the local workspace build. See the [root setup](../../README.md) first.

## Install the actual artifact

From the Immune repository, create a tarball outside the checkout. The prepack script builds both formats.

```sh
pnpm --filter @immune/node pack --pack-destination /tmp
```

From the Express project, install the path printed by pack, for example `npm install /tmp/immune-node-0.1.0.tgz`. This does not require registry publication. Provide only the application's agent credentials to this process. Use the generated local values for the synthetic demo only.

```sh
export IMMUNE_CONTROL_PLANE_URL=http://127.0.0.1:4100
export IMMUNE_APP_ID='<application ID>'
export IMMUNE_API_KEY='<application agent key>'
export IMMUNE_DEPLOYMENT_ID='<deployment ID>'
export IMMUNE_APP_VERSION='<version>'
```

Behind a proxy or load balancer set `IMMUNE_TRUST_PROXY=true` (or `trustProxy: true`) so the client address comes from `X-Forwarded-For`; origin sessions and `request.ip` rules then see the real client. Give each process a private writable `IMMUNE_CACHE_DIR` (default `.immune`). Exclude it from version control and public static assets. It contains registration material including a pseudonym key. Never provide owner or MCP tokens to the app.

## Choose one startup path

For CommonJS run `node --require @immune/node/register server.cjs`. For ESM run `node --import @immune/node/register server.mjs`. Substitute the real entry file. For a launcher that preserves Node options, set `NODE_OPTIONS="--require @immune/node/register"` or `NODE_OPTIONS="--import @immune/node/register"` on that service only. Apply it to every worker. Preloading starts registration asynchronously.

For explicit integration use this ESM entry point. In CommonJS use `const { immune } = require("@immune/node")` and await initialization inside your async startup function.

```js
import express from "express"
import { immune } from "@immune/node"

await immune.initialize({
  apiKey: process.env.IMMUNE_API_KEY,
  applicationId: process.env.IMMUNE_APP_ID
})
const app = express()
app.get("/health", (_req, res) => res.sendStatus(204))
app.listen(3000, "127.0.0.1")
```

For a listener you own, replace the startup above with the following. Do not also preload. Initialization is shared per process and the first options win.

```js
import { createServer } from "node:http"
import express from "express"
import { immune } from "@immune/node"

await immune.initialize({ autoInstrument: false })
const app = express()
app.get("/health", (_req, res) => res.sendStatus(204))
createServer(immune.wrapListener(app)).listen(3000, "127.0.0.1")
```

Alternatively, with automatic instrumentation disabled, put `app.use(immune.expressMiddleware())` before parsers, authentication and routes, then use `app.listen`. Earlier middleware is outside that protection.

## Add verified identity and business context

Insert the following inside a protected handler after your application has authenticated the user and checked its own permissions. Here `principal` and `invoice` come from trusted application lookups. Call before sending headers or exporting data.

```js
try {
  immune.setIdentity({
    authenticated: true,
    authenticationOutcome: "success",
    userId: principal.id,
    sessionId: principal.sessionId,
    role: principal.role,
    tenantId: principal.tenantId,
    actorType: "human"
  })
  immune.recordBusinessEvent({
    action: "invoice.export",
    resourceType: "invoice",
    resourceId: invoice.id,
    resourceTenantId: invoice.tenantId,
    sensitivity: "high"
  })
} catch (error) {
  if (error instanceof ImmuneBlockedError) return
  return next(error)
}
return exportInvoice(invoice, res)
```

Import `ImmuneBlockedError` alongside `immune`. The agent has handled the blocked response. To avoid throwing for the operation, replace recordBusinessEvent with `const result = immune.protect("invoice.export", { sensitivity: "high" })` and `if (!result.ok) return`. Do not call both for one operation. setIdentity can still throw. Outside an instrumented request setIdentity is a no-op and protect can return success without evaluation.

## Verify coverage

1. Send a normal request, e.g. `curl -i http://127.0.0.1:3000/health`. Expect 204 for the examples.
2. Inspect `immune.status()` inside that process. Check registered, activeBundleRevision against the intended revision, policyCount, protectionPaused, bundleStale, lastRejection, cacheError and droppedEventsTotal. Registration alone does not mean a policy exists.
3. Confirm the agent and endpoint in the control plane after a flush. On a disposable app verify a scoped quarantine gives 503 before the handler and an unrelated route still succeeds. A 401 StepUp challenge requires an application authentication flow.
4. Stop accepting requests before awaiting `immune.shutdown()`. Export is best effort. Review [transport and outage limits](../../ARCHITECTURE.md) before relying on startup or restart coverage.
