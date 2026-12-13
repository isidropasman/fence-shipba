# Vercel

Run `pnpm --filter @immune/enforcer-vercel test` for the local HTTP adapter test. It never contacts Vercel.

For a real read-only check use a dedicated test project with an active firewall. Export `VERCEL_PROJECT_ID`, `VERCEL_TEAM_ID` and `VERCEL_TOKEN` with access to the team and project firewall. From the repository root run

```sh
pnpm --filter @immune/enforcer-vercel exec tsx -e '
import { VercelEnforcer } from "./src/index.ts"
const edge = new VercelEnforcer({
  projectId: process.env.VERCEL_PROJECT_ID,
  teamId: process.env.VERCEL_TEAM_ID,
  token: process.env.VERCEL_TOKEN
})
edge.capabilities().then(console.dir)'
```

For an authorized test deployment grant firewall write access. Run `validatePolicy(policy)`, then `deployPolicy(approvedPolicy)`, `reconcile(approvedPolicy)`, and `rollbackPolicy(policy.id)`. Only permanent enforced denies with a supported literal `request.method equals` and empty scope are supported. The rule applies to the whole project. Reserve rule names and descriptions beginning with `immune:`. Serialize changes per project. Reconcile after propagation and before retrying an uncertain write. Replacing a revision requires an explicit rollback and a new deployment, which leaves a protection gap. The adapter cannot safely infer the update payload for an existing rule and never overwrites the project firewall.

[Read active configuration](https://vercel.com/docs/rest-api/security/read-firewall-configuration) · [Update configuration](https://vercel.com/docs/rest-api/security/update-firewall-configuration)

## Traffic origin conditions

A policy condition (a single leaf or one `all` list) on `request.country`, `request.asn`, `request.ip` or `request.userAgent` becomes a Vercel condition of type `geo_country`, `geo_as_number`, `ip_address` or `user_agent`, combined with the path and method conditions of every route. `equals`/`not-equals`/`in`/`not-in` map to `eq`/`neq`/`inc`/`ninc`, `in-cidr` to `inc` with the ranges, and user-agent `contains` to `sub`. Without a route the rule is project-wide and needs at least one such condition. Vercel compares case-insensitively, so a user-agent rule can block more than the in-process engine; negated user-agent matches, `any`/`not` groups and nested groups are refused. Only `deny` is emitted: the policy language has no challenge action.

Type and operator names come from the request model of the official SDK (`vercel/sdk`, `src/models/updatefirewallconfigop.ts`) and the [rule configuration reference](https://vercel.com/docs/vercel-firewall/vercel-waf/rule-configuration).
