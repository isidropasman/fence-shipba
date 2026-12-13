# Cloudflare

Run `pnpm --filter @immune/enforcer-cloudflare test` for the local HTTP adapter test. It never contacts Cloudflare.

For a real read-only check, use a dedicated test zone with an existing `http_request_firewall_custom` entry point. Export `CLOUDFLARE_ZONE_ID` and `CLOUDFLARE_API_TOKEN` with Zone Read and Zone WAF Read restricted to that zone. From the repository root run

```sh
pnpm --filter @immune/enforcer-cloudflare exec tsx -e '
import { CloudflareEnforcer } from "./src/index.ts"
const edge = new CloudflareEnforcer({
  zoneId: process.env.CLOUDFLARE_ZONE_ID,
  token: process.env.CLOUDFLARE_API_TOKEN
})
edge.capabilities().then(console.dir)'
```

For an authorized test deployment grant Zone WAF Edit. Use a zone dedicated to one application. Run `validatePolicy(policy)`, then `deployPolicy(approvedPolicy)`, `reconcile(approvedPolicy)`, and `rollbackPolicy(policy.id)`. Only enforced permanent denies with literal `request.method equals` and empty scope are supported. The rule applies to the whole zone. Serialize changes per zone. Reserve the `immune:` ref namespace for Immune. A successful response reflects configuration, not global propagation. Reconcile again after propagation. The adapter never replaces the ruleset or creates a missing entry point.

[Cloudflare Rulesets API](https://developers.cloudflare.com/ruleset-engine/rulesets-api/) · [Plan limits](https://developers.cloudflare.com/waf/custom-rules/)
