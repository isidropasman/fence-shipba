import { VercelEnforcer } from "../src/index";
import { type FieldSpec, type ShapeReport, checkShape, mergeReports, prefixReport } from "./shape";

export const VERCEL_ACTIVE_CONFIG_ENDPOINT = "GET https://api.vercel.com/v1/security/firewall/config/active";
export const VERCEL_ACTIVE_CONFIG_DOC =
  "https://vercel.com/docs/rest-api/reference/endpoints/security/read-firewall-configuration";

/** Every field of the active firewall configuration, as the `config` and `rule` schemas of `src/index.ts` read it. */
export const VERCEL_CONFIG_FIELDS: readonly FieldSpec[] = [
  {
    path: "firewallEnabled",
    kinds: ["boolean"],
    use: "required",
    purpose: "deploy is refused and status reads drifted while the firewall is off",
  },
  { path: "rules", kinds: ["array"], use: "required", purpose: "where the rule owned by a policy is looked up" },
  { path: "rules[].id", kinds: ["string"], use: "required", purpose: "resourceId of the receipt; target of rules.remove" },
  { path: "rules[].name", kinds: ["string"], use: "required", purpose: "ownership: equals ruleName(policyId)" },
  {
    path: "rules[].description",
    kinds: ["string", "null"],
    use: "optional",
    purpose: "ownership marker immune-<revision>-<digest>; required on rules we own",
  },
  { path: "rules[].active", kinds: ["boolean"], use: "required", purpose: "an inactive rule reads as drifted" },
  { path: "rules[].valid", kinds: ["boolean"], use: "optional", purpose: "valid === false reads as drifted" },
  {
    path: "rules[].conditionGroup",
    kinds: ["array"],
    use: "optional",
    purpose: "digest of the conditions; checked strictly on rules we own",
    opaque: true,
  },
  {
    path: "rules[].action",
    kinds: ["object"],
    use: "optional",
    purpose: "must be a plain deny; checked strictly on rules we own",
    opaque: true,
  },
  { path: "rules[].validationErrors", kinds: ["string", "array", "object", "null"], use: "known", purpose: "not read", opaque: true },
  { path: "ownerId", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "projectKey", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "id", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "version", kinds: ["number"], use: "known", purpose: "not read" },
  { path: "updatedAt", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "crs", kinds: ["object"], use: "known", purpose: "not read", opaque: true },
  { path: "ips", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
  { path: "changes", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
  { path: "managedRules", kinds: ["object"], use: "known", purpose: "not read", opaque: true },
  { path: "botIdEnabled", kinds: ["boolean"], use: "known", purpose: "not read" },
  { path: "botIdRoutes", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
  { path: "conditions", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
  { path: "logHeaders", kinds: ["array", "string"], use: "known", purpose: "not read", opaque: true },
  { path: "rulesets", kinds: ["array", "object"], use: "known", purpose: "not read", opaque: true },
];

/**
 * A rule named `immune-…` is read through strict schemas (`storedGroups` and the mitigate action of
 * `inspect`): a key outside this list does not fail the parse, it makes the rule read as drifted.
 */
export const VERCEL_OWNED_RULE_FIELDS: readonly FieldSpec[] = [
  { path: "description", kinds: ["string"], use: "required", purpose: "immune-<revision>-<digest> marker" },
  { path: "conditionGroup", kinds: ["array"], use: "required", purpose: "one group per route" },
  { path: "conditionGroup[].conditions", kinds: ["array"], use: "required", purpose: "at least one condition per group" },
  { path: "conditionGroup[].conditions[].type", kinds: ["string"], use: "required", purpose: "part of the digest" },
  { path: "conditionGroup[].conditions[].op", kinds: ["string"], use: "required", purpose: "part of the digest" },
  {
    path: "conditionGroup[].conditions[].value",
    kinds: ["string", "array"],
    use: "required",
    purpose: "part of the digest",
    opaque: true,
  },
  { path: "conditionGroup[].conditions[].neg", kinds: ["boolean"], use: "optional", purpose: "must be false or absent" },
  { path: "action", kinds: ["object"], use: "required", purpose: "must be a plain deny" },
  { path: "action.mitigate", kinds: ["object"], use: "required", purpose: "must be a plain deny" },
  { path: "action.mitigate.action", kinds: ["string"], use: "required", purpose: 'must be "deny"' },
  { path: "action.mitigate.actionDuration", kinds: ["null"], use: "optional", purpose: "must be null or absent" },
  { path: "action.mitigate.rateLimit", kinds: ["null"], use: "optional", purpose: "must be null or absent" },
  { path: "action.mitigate.redirect", kinds: ["null"], use: "optional", purpose: "must be null or absent" },
  { path: "action.mitigate.bypassSystem", kinds: ["null"], use: "optional", purpose: "must be null or absent" },
];

export const VERCEL_OWNED_PREFIX = "immune-";
const SENTINEL_POLICY = "immune-contract-sentinel";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const replay =
  (body: unknown): typeof fetch =>
  async () =>
    new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

const enforcer = (fetchImpl: typeof fetch) => new VercelEnforcer({ projectId: "contract", token: "contract", fetch: fetchImpl });

export type ParseOutcome = { ok: true } | { ok: false; error: string };

/** Runs the body through the real `config` schema: the only way in is the adapter's own read path. */
export async function parseVercelActiveConfig(body: unknown): Promise<ParseOutcome> {
  const status = await enforcer(replay(body)).getPolicyStatus(SENTINEL_POLICY);
  return status.status === "unknown" ? { ok: false, error: status.error ?? "rejected" } : { ok: true };
}

export function readVercelPolicyStatus(body: unknown, policyId: string) {
  return enforcer(replay(body)).getPolicyStatus(policyId);
}

export function ownedRuleIndexes(body: unknown): number[] {
  if (!isRecord(body) || !Array.isArray(body.rules)) return [];
  return body.rules.flatMap((rule: unknown, index) =>
    isRecord(rule) && typeof rule.name === "string" && rule.name.startsWith(VERCEL_OWNED_PREFIX) ? [index] : [],
  );
}

export function checkVercelActiveConfig(body: unknown): ShapeReport {
  const reports = [checkShape(VERCEL_CONFIG_FIELDS, body)];
  if (isRecord(body) && Array.isArray(body.rules)) {
    for (const index of ownedRuleIndexes(body)) {
      const rule: unknown = body.rules[index];
      if (!isRecord(rule)) continue;
      const strict = { description: rule.description, conditionGroup: rule.conditionGroup, action: rule.action };
      reports.push(prefixReport(checkShape(VERCEL_OWNED_RULE_FIELDS, strict), `rules[${index}]`));
    }
  }
  return mergeReports(reports);
}
